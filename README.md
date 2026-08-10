# filetrans

`filetrans` provides the `ft` command for resumable file transfer over plain TCP or TLS.

- `ft` with the default `-a 0.0.0.0` runs as a server; `ft -s -a HOST` serves on a specific
  bind address instead (for example `-a 127.0.0.1` to only accept local connections).
- `ft -a HOST` acts as a client and supports `get`, `put`, `hash`, and `list`.
- `ft web` starts an optional Flask-based web UI if `flask` is installed (`pip install filetrans[web]`).

Key behaviors:

- No required third-party dependencies, Python 3.10+.
- Optional TLS by default, disabled with `-n`. The server certificate is generated locally on
  first use (never shipped with the package) and clients pin its fingerprint.
- Block-based parallel transfer with resumable `.ft.meta` files. Worker count, block size and
  block count are bounded on both ends from a single set of limits in `filetrans/protocol.py`;
  the block ceiling is derived from the protocol message limit, so an accepted transfer can
  never produce a hash exchange the peer rejects as too large. The block size window
  (`MIN_BLOCK_SIZE`..`MAX_BLOCK_SIZE`) is the same on both sides, and its upper bound is what
  the meta header can actually store, so a transfer never fails after the target file has
  already been created. `.ft.meta` files are validated on load, and states that only exist
  while a transfer runs are reset to pending on resume.
- Every announced length is checked against the length that was requested, in both
  directions. A peer that reports a shorter, longer or negative range has its transfer
  aborted with the `.ft.meta` file kept for resume, instead of the range being marked done
  with bytes missing or with neighbouring blocks overwritten.
- Token-based authentication. The server generates a random token on first run and stores it
  in `~/.ft/token.txt` (mode `0600`). The token is printed only when it is newly created or
  rotated — a normal restart prints just the file path, so the credential does not end up in
  journald, docker logs or a CI transcript on every boot. Use `--show-token` to print it on
  demand.
- `--root DIR` confines all server file access to `DIR`. Without it the server exposes the
  whole filesystem to anyone holding the token, so it is strongly recommended.

## Token management

```bash
ft --root /srv/files            # first run creates ~/.ft/token.txt and prints the token
ft --root /srv/files            # later starts do not reprint it
ft --show-token                 # print the stored token on demand
ft --root /srv/files -r         # rotate: new random token, old one kept in ~/.ft/token.old.txt
ft -a 10.0.0.2 -k TOKEN -m list # clients may pass a token explicitly with -k
```

## TLS and certificate pinning

The server creates a self-signed certificate in `~/.ft/tls-cert.pem` / `tls-key.pem` (key mode
`0600`) the first time it runs with TLS enabled, using the `cryptography` package if present or
the `openssl` command line tool otherwise. Certificates left over from older releases (which
shipped a hard-coded key) are detected and regenerated automatically.

Since the certificate is self-signed, clients pin it on first contact and store the fingerprint
in `~/.ft/known-hosts.tsv`. If the fingerprint later changes, the transfer aborts with a
mismatch error instead of silently trusting a possible man-in-the-middle. First-use pinning is a
compare-and-set under a lock file: if two first connections race, the certificate pinned first
wins and the other connection aborts with a mismatch rather than sending its token to a
certificate that is not the trusted one. The lock serializes threads always and processes via
`flock` (POSIX) or `msvcrt.locking` (Windows); on a platform offering neither, pinning is
refused with a message pointing at `--fingerprint` rather than silently degrading.

```bash
ft --show-fingerprint                  # print the local server certificate fingerprint
ft -a 10.0.0.2 -m list -t /srv/files   # first run pins the fingerprint and reports it
ft -a 10.0.0.2 --fingerprint AB:CD:... -m list -t /srv/files   # verify explicitly
ft -a 10.0.0.2 --no-tofu -m list -t /srv/files                 # refuse unpinned servers
```

If a server certificate is regenerated on purpose, delete its line from
`~/.ft/known-hosts.tsv` and connect again.

## Examples

```bash
ft --root /srv/files
ft -s -a 127.0.0.1 --root /srv/files    # serve on loopback only
ft -a 10.0.0.2 -m list -t /srv/files
ft -a 10.0.0.2 -m get -f /srv/files/movie.mkv -t ./movie.mkv
ft -a 10.0.0.2 -m put -f ./movie.mkv -t /srv/files/uploads/movie.mkv   # under --root
ft -a 10.0.0.2 -m hash -f /srv/files/movie.mkv
ft -x ./movie.mkv.ft.meta
ft web
```

In the web UI, saved hosts are listed on the left; clicking a row (or focusing it and
pressing Enter) fills host and port into the operation form and selects that host's saved
entry. Host, port and token are then all taken from the saved entry server-side, so a
forged request cannot pair a saved token with a different endpoint. The token itself is never sent to
the browser — the row carries only an opaque handle and the token is looked up server-side
— because the web UI has no authentication of its own. An optional TLS fingerprint field
lets you verify the peer explicitly instead of relying on trust on first use.

`ft web` binds to `127.0.0.1` by default. Anyone who can reach the address it is bound to
can start transfers with the saved tokens, so do not expose it on an untrusted network.

## Security note

TLS uses a locally generated self-signed certificate with fingerprint pinning, which protects
against passive eavesdropping and against man-in-the-middle attacks after the first (trusted)
connection. Verify the fingerprint out of band with `ft --show-fingerprint` when pinning for
the first time over an untrusted network. Always run the server with `--root` so a leaked token
cannot be used to read or write arbitrary files.

`--root` validates the resolved path against the root and opens files with `O_NOFOLLOW`, so a
symlink cannot be substituted for the file itself between the check and the open. Validation
and use are still not fully atomic for *directory* components: a local user with write access
inside the served tree could in principle swap a parent directory for a symlink during that
window. Closing that requires descriptor-relative traversal throughout, so for now do not give
untrusted local users write access to the served tree.
