import asyncio
import logging
import re
from impacket.smbconnection import SMBConnection

from constants import framework_tool


class SMBScanner:
    @framework_tool("Test if a target is vulnerable to SMB Null Sessions.")
    def check_null_session(self, target, remoteName=False):
        """Attempts a Null Session connection to a target SMB share."""
        from utils.scope_gate import check_scan, ScopeGateError
        _sc_ok, _sc_reason = check_scan(target)
        if not _sc_ok:
            raise ScopeGateError(f"scope gate: {_sc_reason}")
        conn = None
        try:
            # timeout=2 to keep the scan moving
            conn = SMBConnection(target, target, timeout=2)
            # Attempt login with empty user and empty password
            conn.login("", "")
            return True
        except Exception:
            logging.getLogger(__name__).debug(
                "swallowed exception in check_null_session", exc_info=True
            )
            return False
        finally:
            if conn is not None:
                try:
                    conn.logoff()
                except Exception:
                    try:
                        conn.close()
                    except Exception:
                        logging.getLogger(__name__).debug(
                            "swallowed exception closing SMBConnection", exc_info=True
                        )

    async def scan_subnet(self, targets) -> dict:
        """Iterates through targets and returns null-session scan results."""
        if isinstance(targets, str):
            target_list = [t for t in re.split(r"[\s,]+", targets.strip()) if t]
        else:
            target_list = [str(t).strip() for t in (targets or []) if str(t).strip()]
        loop = asyncio.get_running_loop()
        results = []
        vulnerable = []
        for target in target_list:
            is_vuln = await loop.run_in_executor(None, self.check_null_session, target)
            results.append({"target": target, "null_session": is_vuln})
            if is_vuln:
                vulnerable.append(target)
        return {
            "status": "Success",
            "checked": len(target_list),
            "vulnerable": vulnerable,
            "results": results,
        }


@framework_tool("Run an SMB Null Session scan on a list of targets.")
async def run_smb_recon(targets):
    scanner = SMBScanner()
    return await scanner.scan_subnet(targets)
