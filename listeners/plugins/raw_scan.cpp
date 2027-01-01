#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <random>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <unistd.h>

uint16_t checksum(const uint16_t* data, size_t length) {
    uint32_t sum = 0;
    while (length > 1) {
        sum += *data++;
        length -= 2;
    }
    if (length == 1) {
        uint16_t tmp = 0;
        *(uint8_t*)&tmp = *(uint8_t*)data;
        sum += tmp;
    }
    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return static_cast<uint16_t>(~sum);
}

extern "C" {
    /**
     * raw_syn_scan
     * Returns 1 if port is open, 0 if closed/filtered, -2 on EPERM/EACCES,
     * -1 on other error.
     */
    int raw_syn_scan(const char* source_ip,
                 const char* target_ip,
                 uint16_t port,
                 int timeout_ms) {
        if (!source_ip || !target_ip || port == 0 || timeout_ms <= 0) {
            return -1;
        }

        struct in_addr src_in{};
        struct in_addr dst_in{};
        if (inet_pton(AF_INET, source_ip, &src_in) != 1 ||
            inet_pton(AF_INET, target_ip, &dst_in) != 1) {
            return -1;
        }

        int s = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
        if (s < 0) {
            return (errno == EPERM || errno == EACCES) ? -2 : -1;
        }

        // Tell the kernel not to put its own IP header on this packet
        int one = 1;
        if (setsockopt(s, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
            close(s);
            return -1;
        }

        struct sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_port = htons(port);
        sin.sin_addr = dst_in;

        // Build the packet buffer (IP Header + TCP Header)
        const uint16_t total_len =
            static_cast<uint16_t>(sizeof(struct iphdr) + sizeof(struct tcphdr));
        char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)]{};

        struct iphdr *iph = reinterpret_cast<struct iphdr *>(packet);
        struct tcphdr *tcph =
            reinterpret_cast<struct tcphdr *>(packet + sizeof(struct iphdr));

        std::random_device rd;
        const uint16_t src_port = static_cast<uint16_t>(49152u + (rd() % 16383u));
        const uint32_t seq_num = rd();

        // IP Header
        iph->ihl = 5;
        iph->version = 4;
        iph->tos = 0;
        iph->tot_len = htons(total_len);
        iph->id = htons(static_cast<uint16_t>(rd()));
        iph->frag_off = 0;
        iph->ttl = 64;
        iph->protocol = IPPROTO_TCP;
        iph->check = 0;
        iph->saddr = src_in.s_addr;
        iph->daddr = dst_in.s_addr;

        // TCP Header
        tcph->source = htons(src_port);
        tcph->dest = htons(port);
        tcph->seq = htonl(seq_num);
        tcph->ack_seq = 0;
        tcph->doff = 5;
        tcph->syn = 1;
        tcph->window = htons(5840);
        tcph->check = 0;
        tcph->urg_ptr = 0;

        // Pseudo header for checksum
        struct pseudo_header {
            uint32_t saddr;
            uint32_t daddr;
            uint8_t placeholder;
            uint8_t protocol;
            uint16_t tcp_len;
        } psh{};

        psh.saddr = iph->saddr;
        psh.daddr = iph->daddr;
        psh.placeholder = 0;
        psh.protocol = IPPROTO_TCP;
        psh.tcp_len = htons(sizeof(tcphdr));

        uint8_t pseudo[sizeof(pseudo_header) + sizeof(tcphdr)]{};
        memcpy(pseudo, &psh, sizeof(psh));
        memcpy(pseudo + sizeof(psh), tcph, sizeof(tcphdr));
        tcph->check = checksum(reinterpret_cast<uint16_t*>(pseudo), sizeof(pseudo));

        // Send exactly total_len bytes (host order)
        if (sendto(s, packet, total_len, 0,
                   reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) < 0) {
            close(s);
            return -1;
        }

        // Wait up to timeout_ms for a matching reply from target_ip:port -> src_port
        struct timespec now{};
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            close(s);
            return -1;
        }
        const int64_t deadline_ms =
            static_cast<int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000 + timeout_ms;

        unsigned char buffer[65536];
        const uint16_t src_port_n = htons(src_port);
        const uint16_t dst_port_n = htons(port);

        while (true) {
            if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
                close(s);
                return -1;
            }
            const int64_t now_ms =
                static_cast<int64_t>(now.tv_sec) * 1000 + now.tv_nsec / 1000000;
            const int64_t remaining_ms = deadline_ms - now_ms;
            if (remaining_ms <= 0) {
                close(s);
                return 0; // Filtered/Closed
            }

            struct timeval tv{};
            tv.tv_sec = static_cast<time_t>(remaining_ms / 1000);
            tv.tv_usec = static_cast<suseconds_t>((remaining_ms % 1000) * 1000);
            if (setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
                close(s);
                return -1;
            }

            struct sockaddr_in saddr{};
            socklen_t saddr_size = sizeof(saddr);
            ssize_t data_size = recvfrom(
                s, buffer, sizeof(buffer), 0,
                reinterpret_cast<struct sockaddr *>(&saddr), &saddr_size);
            if (data_size < 0) {
                if (errno == EINTR) {
                    continue;
                }
                close(s);
                return (errno == EAGAIN || errno == EWOULDBLOCK) ? 0 : -1;
            }

            if (static_cast<size_t>(data_size) < sizeof(struct iphdr)) {
                continue;
            }
            const struct iphdr *res_iph = reinterpret_cast<const struct iphdr *>(buffer);
            const size_t ip_hdr_len = static_cast<size_t>(res_iph->ihl) * 4;
            if (res_iph->version != 4 ||
                ip_hdr_len < sizeof(struct iphdr) ||
                res_iph->protocol != IPPROTO_TCP ||
                static_cast<size_t>(data_size) < ip_hdr_len + sizeof(struct tcphdr)) {
                continue;
            }
            if (res_iph->saddr != dst_in.s_addr) {
                continue;
            }

            const struct tcphdr *res_tcph =
                reinterpret_cast<const struct tcphdr *>(buffer + ip_hdr_len);
            if (res_tcph->source != dst_port_n || res_tcph->dest != src_port_n) {
                continue;
            }
            if (res_tcph->rst) {
                close(s);
                return 0;
            }
            if (res_tcph->syn && res_tcph->ack) {
                close(s);
                return 1;
            }
        }
    }
}
