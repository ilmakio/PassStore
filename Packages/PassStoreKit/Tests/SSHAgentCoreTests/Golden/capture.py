#!/usr/bin/env python3
"""Re-records the golden agent traffic in this directory from real OpenSSH tools.

Everything runs in a fresh temporary directory with throwaway, test-only keys whose private
halves are deleted afterwards; only public keys, signed data and signatures are written here.
SSH_AUTH_SOCK is set only in the environment of the child processes, so the user's own agent,
~/.ssh and keychain are never touched.

How it works: a temporary `ssh-agent -D` holds the test keys; this script listens on a second
socket and relays every message to that agent, recording each request and reply. OpenSSH
clients are pointed at the relay:

  * `ssh-add -L`
  * `ssh-keygen -Y sign -n git` with an Ed25519, an ECDSA P-256 and an RSA 3072 key
  * `ssh` to a loopback-only `sshd` started for the capture (account `nobody`, so no personal
    account name ends up in the files), which sends `session-bind@openssh.com` and a
    host-bound userauth sign request
  * a `query` extension request sent by this script

Each file `<name>.agent` holds the conversation as frames: `uint32 length` + message, request
then reply, in order. `manifest.txt` names the tool version and the public keys.

Usage: python3 -I capture.py   (from this directory; needs /usr/bin/ssh*, /usr/sbin/sshd)
"""

import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = "/usr/bin"
TIMEOUT = 20


def run(args, env=None, **kwargs):
    return subprocess.run(args, env=env, timeout=TIMEOUT, check=True, capture_output=True, **kwargs)


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            return None
        data += chunk
    return data


def read_frame(sock):
    header = read_exact(sock, 4)
    if header is None:
        return None
    (length,) = struct.unpack(">I", header)
    body = read_exact(sock, length)
    return None if body is None else header + body


class Relay:
    """Accepts clients on `path` and relays each message to the real agent at `upstream`."""

    def __init__(self, path, upstream):
        self.path = path
        self.upstream = upstream
        self.frames = []
        self.lock = threading.Lock()
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(path)
        self.server.listen(4)
        self.server.settimeout(0.2)
        self.stopped = False
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stopped:
            try:
                client, _ = self.server.accept()
            except socket.timeout:
                continue
            threading.Thread(target=self.handle, args=(client,), daemon=True).start()

    def handle(self, client):
        agent = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        agent.connect(self.upstream)
        with client, agent:
            while True:
                request = read_frame(client)
                if request is None:
                    return
                agent.sendall(request)
                reply = read_frame(agent)
                with self.lock:
                    self.frames.append(request)
                    self.frames.append(reply)
                client.sendall(reply)

    def take(self):
        time.sleep(0.2)
        with self.lock:
            frames, self.frames = self.frames, []
        return b"".join(frames)

    def close(self):
        self.stopped = True
        self.thread.join()
        self.server.close()


def write(name, data):
    with open(os.path.join(HERE, name), "wb") as handle:
        handle.write(data)
    print(f"{name}: {len(data)} bytes")


def main():
    work = tempfile.mkdtemp(prefix="psg.", dir="/tmp")
    agent_process = None
    sshd_process = None
    relay = None
    try:
        env = {"PATH": "/usr/bin:/bin:/usr/sbin", "HOME": work}
        keys = {}
        for name, args in [
            ("ed25519", ["-t", "ed25519"]),
            ("ecdsa-p256", ["-t", "ecdsa", "-b", "256"]),
            ("rsa-3072", ["-t", "rsa", "-b", "3072"]),
        ]:
            path = os.path.join(work, name)
            run([f"{TOOLS}/ssh-keygen", "-q", "-N", "", "-C", f"passstore-test-only-{name}", "-f", path] + args, env=env)
            keys[name] = path

        agent_socket = os.path.join(work, "agent.sock")
        agent_process = subprocess.Popen(
            [f"{TOOLS}/ssh-agent", "-D", "-a", agent_socket], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            if os.path.exists(agent_socket):
                break
            time.sleep(0.05)
        child_env = dict(env, SSH_AUTH_SOCK=agent_socket)
        for path in keys.values():
            run([f"{TOOLS}/ssh-add", "-q", path], env=child_env)

        relay_socket = os.path.join(work, "relay.sock")
        relay = Relay(relay_socket, agent_socket)
        client_env = dict(env, SSH_AUTH_SOCK=relay_socket)

        run([f"{TOOLS}/ssh-add", "-L"], env=client_env)
        write("ssh-add-L.agent", relay.take())

        message = os.path.join(work, "message.txt")
        with open(message, "wb") as handle:
            handle.write(b"PassStore golden message\n")
        signatures = {}
        for name, path in keys.items():
            run([f"{TOOLS}/ssh-keygen", "-Y", "sign", "-n", "git", "-f", path + ".pub", message], env=client_env)
            write(f"sshsig-{name}.agent", relay.take())
            with open(message + ".sig", "rb") as handle:
                signatures[name] = handle.read()
            os.remove(message + ".sig")
        for name, armored in signatures.items():
            write(f"sshsig-{name}.sig", armored)
        shutil.copy(message, os.path.join(HERE, "sshsig-message.txt"))

        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.connect(relay_socket)
            body = bytes([27]) + struct.pack(">I", 5) + b"query"
            client.sendall(struct.pack(">I", len(body)) + body)
            read_frame(client)
        write("query.agent", relay.take())

        # Loopback sshd for the session-bind and host-bound userauth capture.
        host_key = os.path.join(work, "host_ed25519")
        run([f"{TOOLS}/ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-C", "passstore-test-only-host", "-f", host_key], env=env)
        authorized = os.path.join(work, "authorized_keys")
        with open(authorized, "wb") as handle:
            with open(keys["ed25519"] + ".pub", "rb") as public:
                handle.write(public.read())
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        config = os.path.join(work, "sshd_config")
        with open(config, "w") as handle:
            handle.write(
                f"ListenAddress 127.0.0.1:{port}\nHostKey {host_key}\nPidFile none\nUsePAM no\n"
                f"StrictModes no\nAuthorizedKeysFile {authorized}\nPasswordAuthentication no\n"
                "KbdInteractiveAuthentication no\nAllowUsers nobody\nLogLevel ERROR\n"
            )
        sshd_process = subprocess.Popen(
            ["/usr/sbin/sshd", "-D", "-e", "-f", config], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        time.sleep(1.0)
        known_hosts = os.path.join(work, "known_hosts")
        result = subprocess.run(
            [f"{TOOLS}/ssh", "-F", "/dev/null", "-p", str(port), "-l", "nobody",
             "-o", f"IdentityAgent={relay_socket}", "-o", f"UserKnownHostsFile={known_hosts}",
             "-o", "StrictHostKeyChecking=no", "-o", "BatchMode=yes", "-o", "ForwardAgent=no",
             "-o", "PubkeyAuthentication=yes", "-o", "IdentitiesOnly=no", "-o", "ConnectTimeout=10",
             "127.0.0.1", "true"],
            env=env, timeout=TIMEOUT, capture_output=True,
        )
        print("ssh exit", result.returncode, result.stderr.decode(errors="replace").strip()[:300])
        write("ssh-userauth.agent", relay.take())

        with open(os.path.join(HERE, "manifest.txt"), "w") as handle:
            version = subprocess.run([f"{TOOLS}/ssh", "-V"], capture_output=True).stderr.decode().strip()
            handle.write(f"Captured with {version} by capture.py. Test-only keys; private halves deleted.\n")
            for name, path in keys.items():
                with open(path + ".pub") as public:
                    handle.write(f"{name}: {public.read().strip()}\n")
            with open(host_key + ".pub") as public:
                handle.write(f"host: {public.read().strip()}\n")
    finally:
        if relay:
            relay.close()
        for process in (agent_process, sshd_process):
            if process:
                process.terminate()
                process.wait(timeout=5)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
