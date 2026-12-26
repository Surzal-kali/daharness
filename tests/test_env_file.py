from utils.env_file import load_missing_env


def test_load_missing_env_fills_empty_values_and_preserves_overrides(tmp_path, monkeypatch):
    import os

    env_file = tmp_path / "generated.env"
    env_file.write_text(
        "HARNESS_DB_PASSWORD_REPL=generated-secret\n"
        "HARNESS_DB_HOST=127.0.0.1\n"
    )
    monkeypatch.setenv("HARNESS_DB_PASSWORD_REPL", "")
    monkeypatch.setenv("HARNESS_DB_HOST", "db.internal")

    load_missing_env(env_file)

    assert os.environ["HARNESS_DB_PASSWORD_REPL"] == "generated-secret"
    assert os.environ["HARNESS_DB_HOST"] == "db.internal"
