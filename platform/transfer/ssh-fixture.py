"""Loopback-only SSH fixture for the Windows integration test.

Called only by check.mjs. The forwarding account has no shell, password,
or outbound destination other than the disposable gateway.
"""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import csv
import subprocess

import asyncssh


async def run():
    root = Path(sys.argv[1]).resolve()
    assert os.environ["TRANSFER_TEST_DISPOSABLE"] == "isolated"
    assert root.parent == Path(tempfile.gettempdir()).resolve()
    assert root.name.startswith("transfer-")
    tests = Path(os.environ["TRANSFER_WINDOWS_TEST"]).resolve(strict=True)
    assert tests.name.startswith("daydream_native") and tests.suffix == ".exe"
    ticket = json.loads((root / "device-test.json").read_text(encoding="utf-8"))
    gateway = ticket["gateway"]
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    key_file = root / "ssh-test-key"
    # Restrict our own newly created test key before writing private bytes.
    # The OpenSSH test process is explicitly disconnected from ssh-agent.
    key_file.touch(exist_ok=False)
    tools = Path(os.environ["SystemRoot"]) / "System32"
    row = subprocess.check_output([str(tools / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
                                  creationflags=0x08000000).decode("ascii", errors="replace")
    sid = next(csv.reader(row.splitlines()))[-1]
    assert sid.startswith("S-1-")
    subprocess.run([str(tools / "icacls.exe"), str(key_file), "/inheritance:r", "/grant:r",
                    "*" + sid + ":(F)"], check=True, creationflags=0x08000000,
                   stdout=subprocess.DEVNULL)
    key_file.write_bytes(client_key.export_private_key("openssh"))

    class Server(asyncssh.SSHServer):
        def public_key_auth_supported(self):
            return True

        def validate_public_key(self, username, key):
            return username == "transfer" and key == client_key.convert_to_public()

        def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
            return dest_host == "127.0.0.1" and dest_port == gateway

    def public(key):
        return key.export_public_key().decode("ascii").split()[1]

    async with await asyncssh.listen(
        "127.0.0.1", 0, server_factory=Server, server_host_keys=[host_key]
    ) as listener:
        ticket.update(host="127.0.0.1", port=listener.get_port(), user="transfer",
                      hostKey=public(host_key), identity=public(client_key))
        (root / "ssh-test.json").write_text(json.dumps(ticket), encoding="utf-8")
        proc = await asyncio.create_subprocess_exec(
            str(tests), "--ignored", "--exact", "transfer::tests::ssh_fixture",
            env=dict(os.environ, DDH_SSH_FIXTURE=str(root)),
            stdout=sys.stdout, stderr=sys.stderr, creationflags=0x08000000
        )
        try:
            return await asyncio.wait_for(proc.wait(), timeout=150)
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()
            key_file.unlink(missing_ok=True)


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))
