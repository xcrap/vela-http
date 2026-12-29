# Where Vela HTTP is used

Four public repositories in the Vela project import `http` across twelve
Vela source files. This count covers the projects listed below at the
revisions in [workspace snapshot 72b47ac](https://github.com/xcrap/vela/tree/72b47ac4faa60be27c701689571a949ba8d3e10f).
All four are maintained under the same GitHub account. The count excludes
the HTTP package's own examples and tests.

## Source integrations

| Project | Importing files | Use |
| --- | ---: | --- |
| [Vela Web](https://github.com/xcrap/vela-web/tree/c339af3831b0d2fc6c68264ec31d3fd8024326f7) | 7 | The [concurrent server](https://github.com/xcrap/vela-web/blob/c339af3831b0d2fc6c68264ec31d3fd8024326f7/concurrent/server.vel#L123-L129) configures request limits, signal draining and worker dispatch. The [parallel client](https://github.com/xcrap/vela-web/blob/c339af3831b0d2fc6c68264ec31d3fd8024326f7/concurrent/parallel.vel#L22-L29) submits two requests before waiting for either result. |
| [Vela Dashboard](https://github.com/xcrap/vela-dashboard/blob/8eab7ad78ca01a17f677b8d4c9bd63d4669c3a83/main.vel#L155-L162) | 1 | Serves the generated benchmark dashboard over HTTP when no output file is requested. |
| [Vela Expenses](https://github.com/xcrap/vela-expenses/blob/45c54fbe4e9df9d78df7ba644d744c079e521bd6/main.vel#L133-L141) | 1 | Its `serve` command publishes an HTML expense report through `http.serve`. |
| [Vela HTTP Bench](https://github.com/xcrap/vela-httpbench/tree/2ae5e40cdd985d7a968521e4676cfe04627e796b) | 3 | Exercises a [GET client](https://github.com/xcrap/vela-httpbench/blob/2ae5e40cdd985d7a968521e4676cfe04627e796b/main.vel#L4-L10), a [PATCH client](https://github.com/xcrap/vela-httpbench/blob/2ae5e40cdd985d7a968521e4676cfe04627e796b/structured/main.vel#L4-L18) and a [concurrent TLS listener](https://github.com/xcrap/vela-httpbench/blob/2ae5e40cdd985d7a968521e4676cfe04627e796b/handlers/main.vel#L5-L23). |

The [Vela 0.8.0 release notes](https://github.com/xcrap/vela/blob/f254711906bfbe9387cf1bf7c6b1799f2d328d99/docs/0.8.md#highlights)
record HTTP revision `45a795b`. The workspace snapshot above subsequently
pinned [HTTP dc017c1](https://github.com/xcrap/vela-http/tree/dc017c174d155a5ec2286fa99a1a1b68845ee42c).

## Reproduce the source count

Run from the root of a Vela checkout with these four submodules initialized.
The commands inspect the recorded commits without switching branches.
Each line identifies one file containing a direct HTTP import. The
workspace repository records the package name in its submodule list.

```sh
set -eu
snapshot=72b47ac4faa60be27c701689571a949ba8d3e10f
for project in packages/vela-web apps/vela-dashboard apps/vela-expenses apps/vela-httpbench; do
    rev=$(git rev-parse "$snapshot:$project")
    echo "$project $rev"
    git -C "$project" grep -lE '^[[:space:]]*import[[:space:]]+http([[:space:]]|$)' "$rev" -- '*.vel'
done
```

## Validation and limits

On x86-64 Linux, all three HTTP Bench entry points built with the
self-hosted Vela tools from the recorded workspace. A local Python peer
served UTF-8 data to the GET client and checked the PATCH body and header.
A separate curl client verified the listener's certificate against the
temporary test CA, negotiated HTTP/2 and received status 200 with the
expected counts of eight bytes and two lines.

The [native checks](https://github.com/xcrap/vela-http/actions/runs/52636834562)
and [protocol verification guide](VERIFICATION.md) provide additional
execution evidence. Loopback requests, workflow runs and source imports
cannot establish how many people use Vela HTTP or how much live traffic it
serves. No independent production deployment or critical infrastructure
dependency has been verified for this record.

For an additional deployment, include a public source or a statement the
operator has authorized for publication, the deployed revision, the role
of the package and the date of the evidence. Report synthetic and live
traffic separately. Omit private customer data and internal addresses.
