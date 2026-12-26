# Contributing

You need Go 1.21 or newer; it downloads the version pinned in `go.mod`.

```sh
make setup
make check
make services/up test/services services/down   # needs Docker
```

[AGENTS.md](AGENTS.md) has the layout, the conventions and what a pull request needs. It applies to people too. Report
security problems as [SECURITY.md](SECURITY.md) describes, not in an issue.
