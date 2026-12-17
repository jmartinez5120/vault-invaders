# Third-Party Notices

Vault Invaders is licensed under the [MIT License](LICENSE). It does not include or vendor
third-party source code. At install time it downloads the following packages from PyPI, each under
its own license:

| Package | Version | License | Project |
|---|---|---|---|
| `cryptography` | 51.0.1 | Apache-2.0 OR BSD-3-Clause | https://github.com/pyca/cryptography |
| `argon2-cffi` | 25.1.0 | MIT | https://github.com/hynek/argon2-cffi |
| `mcp` (Model Context Protocol SDK) | 2.3.0 | MIT | https://github.com/modelcontextprotocol/python-sdk |

These packages pull in their own dependencies (for example `cffi`, `pydantic`, `anyio`,
`starlette`), each under its own license. All of them are permissive licenses compatible with
MIT. Run `pip-licenses` inside the virtual environment for a complete list.

Development only: `pytest` (MIT), https://github.com/pytest-dev/pytest

If you redistribute Vault Invaders together with these packages, for example in a bundled app or
a container image, you must also include their license texts.

## Trademarks

"Space Invaders" is a trademark of TAITO Corporation. Vault Invaders is an independent project,
not affiliated with, endorsed by or sponsored by TAITO. Its retro arcade look is an original homage
and uses no TAITO artwork, sound or code.
