# HTTP forms and file transfers

Build a request with `http.request`, choose the body format with `kind` and
call `http.send`. The response contains the HTTP status, headers and body.
A transport or file error returns a failed `Result`. Check the status even
when `http.send` succeeds.

## URL-encoded fields

Use `http.form` to append an encoded name and value. Start with an empty
string. Fields keep their order and names can repeat. Spaces become `+`
and reserved characters and non-ASCII bytes use percent encoding.

```vela
import http

fn main() {
    q = http.request("POST", arg(1))
    q.kind = "form"
    fields = http.form("", "island", "São Miguel")?
    q.body = http.form(fields, "tag", "sea & sky")?
    reply = http.response(http.send(q)?)
    print(reply.status)
}
```

This sends `island=S%C3%A3o+Miguel&tag=sea+%26+sky` with the media type
`application/x-www-form-urlencoded`. Encoded forms can occupy up to 16 MiB.

## Multipart file upload

Use `http.field` for text and `http.file` for a file. libcurl supplies the
multipart boundary and Content-Type header. Only the filename appears in
the file part. The file opens when the transfer starts.

```vela
import http

fn main() {
    q = http.request("POST", arg(1))
    q.kind = "multipart"
    parts = http.field("", "caption", "View from Pico")?
    q.body = http.file(parts, "photo", arg(2), "image/jpeg")?
    reply = http.response(http.send(q)?)
    print(reply.status)
}
```

Build the part description locally. It contains paths that grant the
request access to files. Never accept a whole description or a file path
from an untrusted source. Pass external text as the value argument of
`http.field`. Values may contain newlines. Names and filenames must be
nonempty and free of control characters, double quotes and backslashes.
Use a media type such as `application/octet-stream` without parameters.

Each request can contain up to 64 parts. The names and media types each
have a 255-byte limit. The complete description, including the text fields,
file paths and framing, can occupy up to 16 MiB.

## Raw binary transfers

Set `kind` to `"upload"` and supply the input file path in `body` to send
the file directly. Its default media type is `application/octet-stream`.
Use `http.sendBinary` if the server might echo binary data in the upload
response. It exposes that response body as Base64.
Set `output` to a trusted local path to stream a response to disk.

```vela
import http

fn main() {
    upload = http.request("PUT", arg(1))
    upload.kind = "upload"
    upload.body = arg(2)
    sent = http.response(http.sendBinary(upload)?)
    if sent.status < 200 || sent.status >= 300 {
        fail("upload failed with HTTP " + text(sent.status))
    }

    download = http.request("GET", arg(1))
    download.output = arg(3)
    received = http.response(http.send(download)?)
    if received.status < 200 || received.status >= 300 {
        fail("download failed with HTTP " + text(received.status))
    }
}
```

Upload files must be regular files. Keep them unchanged until the request
completes. The combined upload file size is limited to 1 GiB per attempt.
Downloads also allow up to 1 GiB per response. Binary data stays out of
Vela strings, including embedded NUL and non-UTF-8 bytes.

File output is incompatible with HEAD, `http.stream` and `http.sendBinary`.
For a download, the response body string is empty. The client writes a
private temporary file in the destination directory and atomically renames
it into place after a complete 2xx response. A successful empty response
creates an empty file. On an HTTP error, partial transfer or local write
failure the previous file remains intact. Use a directory you control.
The client rejects a symbolic link at the final upload or download path.
A process killed during a transfer may leave a temporary file named
`.vela-http-*` in the destination directory.

Run `python3 packages/vela-http/tests/transfer.py` from the repository root
to exercise these operations against loopback fixtures.
