# filetrans

`filetrans` provides the `ft` command for resumable file transfer over plain TCP or TLS.

- `ft` with the default `-a 0.0.0.0` runs as a server.
- `ft -a HOST` acts as a client and supports `get`, `put`, `hash`, and `list`.
- `ft web` starts an optional Flask-based web UI if `flask` is installed.

Key behaviors:

- No required third-party dependencies.
- Optional TLS by default, disabled with `-n`.
- Block-based parallel transfer with resumable `.ft.meta` files.
- Token-based authentication with automatic token creation in `~/.ft/token.txt`.

Examples:

```bash
ft
ft -a 10.0.0.2 -m list -t /srv/files
ft -a 10.0.0.2 -m get -f /srv/files/movie.mkv -t ./movie.mkv
ft -a 10.0.0.2 -m put -f ./movie.mkv -t /srv/uploads/movie.mkv
ft -a 10.0.0.2 -m hash -f /srv/files/movie.mkv
ft -x ./movie.mkv.ft.meta
ft web
```

