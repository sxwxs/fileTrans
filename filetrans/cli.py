from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .client import ClientConfig, client_get, client_put, remote_hash, remote_list
from .config import load_or_create_token
from .meta import MetaInfo, STATUS_NAMES
from .server import serve
from .web import run_web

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
    return parser


def show_meta(meta_file: str) -> int:
    meta = MetaInfo.load(Path(meta_file))
    summary = meta.summary()
    summary["block_statuses"] = [STATUS_NAMES[status] for status in meta.statuses]
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


def run_client(args: argparse.Namespace) -> int:
    token = load_or_create_token(args.k)
    config = ClientConfig(host=args.a, port=args.p, token=token, use_tls=not args.n)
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


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcommand == "web":
        run_web(args.host, args.port)
        return 0
    if args.x:
        return show_meta(args.x)
    token = load_or_create_token(args.k)
    if args.a == DEFAULT_HOST:
        serve(args.a, args.p, token, use_tls=not args.n)
        return 0
    try:
        return run_client(args)
    except Exception as exc:  # pragma: no cover - top-level UX
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

