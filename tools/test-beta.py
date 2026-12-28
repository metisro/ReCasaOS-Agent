"""Audit only local beta artifacts. No install or Fleet connection."""
import hashlib
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tarfile
import tempfile

repo = Path(__file__).resolve().parents[1]
version = (repo / "internal/buildinfo/VERSION").read_text().strip()
release = version + "-beta.2"
out = Path(sys.argv[1]) / ("v" + release)
expected = {"ARCH", "LICENSE", "recasaos-agent", "README.md", "RELEASE_NOTES.md", "install.sh",
            "recasaos-agent.service", "service.sh", "lifecycle.sh", "THIRD_PARTY_NOTICES.txt"}
native = {"x86_64": "amd64", "aarch64": "arm64"}[platform.machine()]
checks = {}

# Pin the verified file manifests independently of the compression library.
# Ordinary development builds still test consistency without freezing edits.
candidate = {
    "amd64": "a48a0f03460349f6c449cf6a7164ac504edad72966ee65f67228acde10f3c818",
    "arm64": "ec825cb974ab5d4049036ebe4d814d8190ac8baced23ad6a666dad1c7b24abb9",
}
if sys.argv[2:] not in ([], ["--candidate"]):
    raise SystemExit("Expected a release directory and optional --candidate")


def verify(condition, message):
    if not condition:
        raise SystemExit(message)


def sums(files):
    return "".join(f"{hashlib.sha256(files[key]).hexdigest()}  {key}\n"
                   for key in sorted(files)).encode()


def smoke(data):
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "recasaos-agent"
        exe.write_bytes(data)
        exe.chmod(0o700)

        def run(*args, expected=0):
            p = subprocess.run([exe, *args], input=b"", capture_output=True, timeout=5)
            verify(p.returncode == expected, "Unexpected CLI result")
            return p.stdout + p.stderr

        verify(run("--version").decode().strip() == "ReCasaOS-Agent " + version, "Incorrect version")
        verify(b"--once" in run("--help"), "Missing setup command")
        run("join", "--code", "-", "--elite-cert", expected=2)
        run("renew-elite-cert", expected=2)
        marker = "synthetic-inline-value"
        verify(marker.encode() not in run("join", "--code", marker, expected=2), "Inline value disclosed")
        run("init", "--root", tmp)
        run("check-config", "--root", tmp)
        run("join", "--code", "-", "--once", "--root", tmp, expected=1)
        verify(not (Path(tmp) / "var/lib/recasaos-agent/identity.json").exists(), "Unexpected identity")


for arch, machine in [("amd64", 62), ("arm64", 183)]:
    folder = f"recasaos-agent-{release}-linux-{arch}"
    name = folder + ".tar.gz"
    checks[name] = (out / name).read_bytes()
    contents = {}
    with tarfile.open(out / name, "r:gz") as tar:
        for member in tar:
            key = Path(member.name).name
            verify(member.name == folder + "/" + key and member.isfile() and key not in contents,
                   "Unexpected archive entry")
            verify(member.mode == (0o755 if key in ("recasaos-agent", "install.sh") else 0o644),
                   "Unexpected permissions")
            data = tar.extractfile(member).read()
            for pattern in (b".ts.net", b"EliteDesk", b"/home/", b"192.168.",
                            b"--elite-cert", b"-----BEGIN PRIVATE KEY", b'"member_key":'):
                verify(pattern not in data, "Private marker in " + key)
            contents[key] = data
    manifest = contents.pop("CONTENTS.sha256")
    verify(manifest == sums(contents), "Member digest mismatch")
    if sys.argv[2:]:
        verify(release == "0.0.24-beta.2" and hashlib.sha256(manifest).hexdigest() == candidate[arch],
               f"{arch} files differ from the reviewed v0.0.24-beta.2 candidate")
        print(arch, "matches reviewed manifest", candidate[arch])
    verify(set(contents) == expected and contents["ARCH"].strip() == arch.encode(), "Unexpected payload")
    verify(contents["LICENSE"] == (repo / "LICENSE").read_bytes() and
           hashlib.sha256(contents["LICENSE"]).hexdigest() ==
           "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30",
           "Expected the complete Apache-2.0 license")
    verify(contents["THIRD_PARTY_NOTICES.txt"].startswith(b"Go distribution / LICENSE\n"),
           "Missing Go license")
    for document in ("RELEASE_NOTES.md", "README.md"):
        verify(release.encode() in contents[document], "Stale beta document")
    elf = contents["recasaos-agent"]
    verify(elf[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", elf, 18)[0] == machine, "Wrong ELF")
    offset = struct.unpack_from("<Q", elf, 32)[0]
    size, count = struct.unpack_from("<HH", elf, 54)
    verify(all(struct.unpack_from("<I", elf, offset + i*size)[0] != 3 for i in range(count)),
           "ELF uses a dynamic interpreter")
    if arch == native:
        smoke(elf)
    print(arch, "archive passed", "with native CLI" if arch == native else "(inspected only)")
verify((out / "SHA256SUMS").read_bytes() == sums(checks), "Archive digest mismatch")
verify({p.name for p in out.iterdir()} == set(checks) | {"SHA256SUMS"}, "Unexpected release files")
print("SHA256SUMS passed")
