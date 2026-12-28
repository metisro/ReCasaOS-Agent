"""Build local, reproducible Direct HTTPS beta archives. Never upload anything."""
import gzip
import hashlib
import platform
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

repo = Path(__file__).resolve().parents[1]
version = (repo / "internal/buildinfo/VERSION").read_text().strip()
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
    raise SystemExit("Invalid version")
release = version + "-beta.2"
if platform.system() != "Linux":
    raise SystemExit("Build on Linux")

out = Path(sys.argv[1] if len(sys.argv) > 1 else "dist").resolve() / ("v" + release)
go = Path(subprocess.check_output(["go", "env", "GOROOT"], text=True).strip())
assets = {
    "LICENSE": "LICENSE",
    "install.sh": "packaging/beta/install.sh",
    "service.sh": "packaging/systemd/service.sh",
    "lifecycle.sh": "packaging/systemd/lifecycle.sh",
    "recasaos-agent.service": "packaging/systemd/recasaos-agent.service",
    "README.md": "docs/PUBLIC_BETA.md",
    "RELEASE_NOTES.md": "docs/RELEASE_NOTES.md",
}
files = {name: (repo / path).read_bytes() for name, path in assets.items()}
licenses = [go / "LICENSE", *sorted((go / "src/vendor/golang.org/x").glob("*/LICENSE"))]
files["THIRD_PARTY_NOTICES.txt"] = b"\n".join(
    b"Go distribution / " + str(p.relative_to(go)).encode() + b"\n" + p.read_bytes() for p in licenses)


def sums(entries):
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n"
                   for name, data in sorted(entries.items())).encode()


def archive(path, entries):
    with path.open("wb") as stream, gzip.GzipFile(filename="", mode="wb", fileobj=stream, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            for name, data in sorted(entries.items()):
                if any(marker in data for marker in (b".ts.net", b"/home/", b"192.168.",
                                                     b"--elite-cert", b"-----BEGIN PRIVATE KEY")):
                    raise SystemExit(f"Private content detected in {name}")
                info = tarfile.TarInfo(path.name.removesuffix(".tar.gz") + "/" + name)
                info.mode = 0o755 if name in ("install.sh", "recasaos-agent") else 0o644
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))


with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    archives = {}
    for arch in ("amd64", "arm64"):
        binary = work / arch
        env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOAMD64="v1",
                   GOARM64="v8.0", GOFLAGS="", GOWORK="off", GOEXPERIMENT="", GOPROXY="off")
        subprocess.run(["go", "build", "-tags=publicbeta", "-trimpath", "-buildvcs=false",
                        "-ldflags=-s -w", "-o", binary, "./cmd/recasaos-agent"], env=env, cwd=repo, check=True)
        members = dict(files, ARCH=(arch + "\n").encode())
        members["recasaos-agent"] = binary.read_bytes()
        members["CONTENTS.sha256"] = sums(members)
        path = work / f"recasaos-agent-{release}-linux-{arch}.tar.gz"
        archive(path, members)
        archives[path.name] = path.read_bytes()
    out.mkdir(parents=True, exist_ok=True)
    for name, data in {**archives, "SHA256SUMS": sums(archives)}.items():
        with tempfile.NamedTemporaryFile(dir=out, delete=False) as f:
            f.write(data)
            os.fchmod(f.fileno(), 0o644)
        os.replace(f.name, out / name)
        if (out / name).read_bytes() != data:
            raise SystemExit("Output verification failed")
    print(out)
