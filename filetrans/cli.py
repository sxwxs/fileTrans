from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import ClientConfig, client_get, client_put, remote_hash, remote_list
from .config import TOKEN_FILE, load_or_create_token, read_token, rotate_token
from .meta import MetaInfo, STATUS_NAMES
from .server import serve
from .tls import format_fingerprint, server_fingerprint

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 14605
DEFAULT_MODE = "get"
DEFAULT_BLOCK_SIZE = 4 * 1024 * 1024


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ft", description="Transfer files over the network.")
    subparsers = parser.add_subparsers(dest="subcommand")
    web = subparsers.add_parser("web", help="start the optional web UI")
    web.add_argument("--host", default="127.0.0.1")
    web.add_argument("--port", type=int, default=8080)

    parser.add_argument("-x", metavar="META", help="show content of a metainfo file")
    parser.add_argument("-a", default=DEFAULT_HOST, help="host name, default 0.0.0.0")
    parser.add_argument("-p", type=int, default=DEFAULT_PORT, help="port number, default 14605")
    parser.add_argument("-f", help="file path to transfer or remote file path")
    parser.add_argument("-m", choices=["put", "get", "hash", "list"], default=DEFAULT_MODE, help="operation mode")
    parser.add_argument("-k", help="auth token")
    parser.add_argument("-n", action="store_true", help="not-safe, disable TLS")
    parser.add_argument("-o", type=int, default=0, help="offset for get hash operations")
    parser.add_argument("-t", help="target file path")
    parser.add_argument("-l", type=int, help="length for get or hash")
    parser.add_argument("-w", type=int, default=4, help="worker count")
    parser.add_argument("-b", type=int, default=DEFAULT_BLOCK_SIZE, help="block size in bytes")
    parser.add_argument(
        "-s",
        "--serve",
        action="store_true",
        help="run as a server even when -a is not the default host",
    )
    parser.add_argument(
        "-r",
        "--rotate-token",
        action="store_true",
        help="generate a new random server token, keeping the previous one in token.old.txt",
    )
    parser.add_argument(
        "--root",
        help="restrict server file access to this directory (recommended)",
    )
    parser.add_argument(
        "--fingerprint",
        help="expected server TLS certificate fingerprint (sha256 hex)",
    )
    parser.add_argument(
        "--no-tofu",
        action="store_true",
        help="refuse to connect to a server whose certificate has not been pinned yet",
    )
    parser.add_argument(
        "--show-fingerprint",
        action="store_true",
        help="print the local server TLS certificate fingerprint and exit",
    )
    parser.add_argument(
        "--show-token",
        action="store_true",
        help="print the stored server token and exit",
    )
    return parser


def show_meta(meta_file: str) -> int:
    meta = MetaInfo.load(Path(meta_file))
    summary = meta.summary()
    summary["block_statuses"] = [STATUS_NAMES[status] for status in meta.statuses]
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def run_client(args: argparse.Namespace, token: str) -> int:
    config = ClientConfig(
        host=args.a,
        port=args.p,
        token=token,
        use_tls=not args.n,
        fingerprint=args.fingerprint,
        trust_on_first_use=not args.no_tofu,
    )
    if args.m == "list":
        entries = remote_list(config, args.t or args.f or ".")
        for entry in entries:
            print(f"{entry['type']:4s} {entry['size']:12d} {entry['name']}")
        return 0
    if args.m == "hash":
        remote_path = args.f or args.t
        if not remote_path:
            raise SystemExit("hash mode requires -f or -t with the remote file path")
        result = remote_hash(config, remote_path, offset=args.o, length=args.l)
        print(result["sha256"])
        return 0
    if args.m == "get":
        remote_path = args.f or args.t
        if not remote_path:
            raise SystemExit("get mode requires -f with the remote file path")
        result = client_get(config, remote_path, args.t if args.f else None, workers=args.w, block_size=args.b)
        print(json.dumps(result, indent=2))
        return 0
    if args.m == "put":
        if not args.f:
            raise SystemExit("put mode requires -f with the local file path")
        result = client_put(config, args.f, args.t, workers=args.w, block_size=args.b)
        print(json.dumps(result, indent=2))
        return 0
    raise SystemExit(f"unsupported mode: {args.m}")


def run_server(args: argparse.Namespace, token: str, reveal_token: bool) -> int:
    # The token is a bearer credential and this line ends up in journald, docker logs or a
    # CI transcript on every restart, which outlives the 0600 file it is stored in. Show
    # it only when the operator cannot know it yet -- a fresh install or an explicit
    # rotation -- and point at the file (or --show-token) otherwise.
    if reveal_token:
        print(f"token: {token}")
    print(f"token file: {TOKEN_FILE}")
    if not reveal_token:
        print("run with --show-token to print the token")
    if not args.n:
        print(f"tls fingerprint: {format_fingerprint(server_fingerprint())}")
    if args.root is None:
        print("warning: no --root given, the server exposes the whole filesystem", file=sys.stderr)
    root = Path(args.root).expanduser() if args.root else None
    serve(args.a, args.p, token, use_tls=not args.n, root=root)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "web":
        from .web import run_web

        run_web(args.host, args.port)
        return 0
    if args.x:
        return show_meta(args.x)
    if args.show_fingerprint:
        print(format_fingerprint(server_fingerprint()))
        return 0
    if args.show_token:
        print(load_or_create_token(args.k))
        return 0
    if args.w < 1:
        raise SystemExit("worker count (-w) must be positive")
    if args.b < 1:
        raise SystemExit("block size (-b) must be positive")
    is_server = args.serve or args.a == DEFAULT_HOST
    if args.rotate_token:
        if not is_server:
            raise SystemExit("--rotate-token only applies to server mode")
        token = rotate_token()
        print("token rotated")
        reveal_token = True
    else:
        # A token that already existed is not news; one created by this very invocation
        # has to be shown once or the operator has no way to reach the server.
        reveal_token = read_token() is None and not args.k
        token = load_or_create_token(args.k)
    try:
        if is_server:
            return run_server(args, token, reveal_token)
        return run_client(args, token)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # pragma: no cover - top-level UX
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

