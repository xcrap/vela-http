"""One public Vela client and response schedule for the HTTP/2 and HTTP/3 peers."""
import time

PROGRAM = r'''
import http

fn muxMode(mode: string) -> bool {
    return mode == "mux" || mode == "muxcancel" || mode == "muxstream" ||
        mode == "muxmany" || mode == "muxcredit" || mode == "muxserial" ||
        mode == "muxtimeout" || mode == "muxpost" || mode == "muxwarm" ||
        mode == "muxfile" || mode == "muxlate"
}

fn muxWait(id: string, index: u64) -> Result {
    response = http.response(http.wait(id)?)
    if response.status != 200 || response.body != text(index) + "-ok" {
        return failure("wrong response for request " + text(index))
    }
    return success("")
}

fn muxOptions(protocol: string, ca: string, timeout: u64) -> Result {
    options = http.version(http.options(2000, timeout, 0, 0, 0), protocol)?
    if ca != "" { return http.trust(options, ca) }
    return success(options)
}

fn multiplex(root: string, protocol: string, ca: string, mode: string) -> Result {
    q = http.request("GET", root + "0")
    q.session = http.session()?
    options = muxOptions(protocol, ca, 10000)?
    q.options = options
    if mode == "muxwarm" {
        // Promote a connection from a completed synchronous wait, then
        // overlap the next two requests without losing peer SETTINGS.
        muxWait(http.submit(q)?, 0)?
        q.url = root + "1"
        a = http.submit(q)?
        q.url = root + "2"
        b = http.submit(q)?
        muxWait(b, 2)?
        muxWait(a, 1)?
        return http.closeSession(q.session)
    }
    if mode == "muxlate" {
        a = http.submit(q)?
        if http.poll(a, 0)? != "0" { return failure("premature completion") }
        q.url = root + "1"
        b = http.submit(q)?
        muxWait(a, 0)?
        muxWait(b, 1)?
        return http.closeSession(q.session)
    }
    if mode == "muxfile" {
        writeFile("mux.bin", "old")?
        q.output = "mux.bin"
        a = http.submit(q)?
        q.output = ""
        q.url = root + "1"
        b = http.submit(q)?
        muxWait(b, 1)?
        while http.poll(a, 100)? == "0" { }
        if readFile("mux.bin")? != "old" { return failure("published download before wait") }
        http.wait(a)?
        if readFile("mux.bin")? != "0-ok" { return failure("wrong download") }
        return http.closeSession(q.session)
    }
    if mode == "muxpost" {
        q.method = "POST"
        data = heap(90 * 1024)
        jobs = stringVector()
        for i in 0..2 {
            q.url = root + text(i)
            for j in 0..data.len { data[j] = 'a' + i * 13 + j % 13 }
            q.body = http.bytesText(data)?
            id = http.submit(q)?
            push(mut jobs, id)
        }
        muxWait(jobs[1], 1)?
        muxWait(jobs[0], 0)?
        return http.closeSession(q.session)
    }
    if mode == "muxserial" {
        for i in 0..40 {
            q.url = root + text(i)
            muxWait(http.submit(q)?, i)?
        }
        return http.closeSession(q.session)
    }
    if mode == "muxmany" || mode == "muxcredit" {
        jobs = stringVector()
        for i in 0..32 {
            q.url = root + text(i)
            id = http.submit(q)?
            push(mut jobs, id)
        }
        extra = http.submit(q)
        if extra.ok { return failure("accepted a 33rd transfer") }
        for i in 0..32 { muxWait(jobs[31 - i], 31 - i)? }
        return http.closeSession(q.session)
    }

    first = ""
    if mode == "muxtimeout" { q.options = muxOptions(protocol, ca, 1500)? }
    if mode == "muxstream" { first = http.stream(q)? }
    else { first = http.submit(q)? }
    q.options = options
    q.url = root + "1"
    second = http.submit(q)?
    q.url = root + "2"
    third = http.submit(q)?
    if mode == "muxstream" {
        if http.statusCode(http.streamHead(first)?) != 200 { return failure("stream head") }
        prefix = http.readChunkBytes(first)?
        if http.bytesText(prefix)? != "0" { return failure("stream prefix") }
    }
    while http.poll(second, 500)? == "0" { }
    muxWait(second, 1)?
    if http.poll(first, 0)? != "0" || http.poll(third, 0)? != "0" {
        return failure("unfinished sibling reported ready")
    }
    if mode == "muxcancel" {
        http.cancel(first)?
        stale = http.wait(first)
        if stale.ok { return failure("wait succeeded after cancel") }
    } else if mode == "muxtimeout" {
        expired = http.wait(first)
        if expired.ok { return failure("missing stream timeout") }
        if http.poll(third, 0)? != "0" { return failure("sibling ended with the timed-out job") }
    }
    // Only this request allows the peer to finish the other responses.
    q.url = root + "3"
    fourth = http.submit(q)?
    muxWait(fourth, 3)?
    muxWait(third, 2)?
    if mode == "muxstream" {
        suffix = http.readChunkBytes(first)?
        if http.bytesText(suffix)? != "-ok" { return failure("stream suffix") }
        end = http.readChunkBytes(first)?
        if end.len != 0 { return failure("stream EOF") }
        http.wait(first)?
    } else if mode != "muxcancel" && mode != "muxtimeout" { muxWait(first, 0)? }
    return http.closeSession(q.session)
}
'''


class Exchange:
    """Map requests by path, independent of dispatch order and wire IDs."""

    def __init__(self, mode):
        self.mode = mode
        self.started = time.monotonic()
        self.count = {"muxmany": 32, "muxcredit": 32, "muxserial": 40, "muxpost": 2,
                      "muxwarm": 3, "muxfile": 2, "muxlate": 2}.get(mode, 4)
        self.streams = {}
        self.held = None

    def receive(self, sid, path, body=b""):
        index = int(path[1:])
        if path != f"/{index}".encode() or not 0 <= index < self.count or index in self.streams:
            raise AssertionError(f"unexpected request {path!r} on stream {sid}")
        self.streams[index] = sid
        if self.mode == "muxpost":
            pattern = (b"abcdefghijklm", b"nopqrstuvwxyz")[index]
            size = 90 * 1024
            if body != (pattern * (size // len(pattern) + 1))[:size]:
                raise AssertionError(f"wrong POST body on {path!r}, received {len(body)} bytes")
            # Neither response starts until both uploads have finished.
            if len(self.streams) == 2:
                yield self.streams[0], True, b"0", False
                yield self.streams[1], True, b"1-ok", True
                yield self.streams[0], False, b"-ok", True
            return
        if body:
            raise AssertionError(f"unexpected GET body on {path!r}")
        if self.mode == "muxwarm":
            if index == 0:
                yield sid, True, b"0-ok", True
            elif len(self.streams) == 3:
                yield self.streams[2], True, b"2-ok", True
                yield self.streams[1], True, b"1-ok", True
            return
        if self.mode in ("muxfile", "muxlate"):
            if len(self.streams) == 2:
                yield self.streams[0], True, b"0-ok", True
                yield self.streams[1], True, b"1-ok", True
            return
        if self.mode == "muxmany":
            # All 32 jobs must be on the wire before the first response.
            if len(self.streams) == self.count:
                for i in range(self.count):
                    yield self.streams[i], True, f"{i}-ok".encode(), True
            return
        if self.mode == "muxcredit":
            # Keep one stream open while advancing the other slot by one.
            if self.held is not None:
                yield self.streams[self.held], True, f"{self.held}-ok".encode(), True
            self.held = index
            if len(self.streams) == self.count:
                yield sid, True, f"{index}-ok".encode(), True
            return
        if self.mode == "muxserial":
            yield sid, True, f"{index}-ok".encode(), True
            return
        if len(self.streams) == 3:
            # Leave two partial bodies outstanding across completion of /1.
            for i in (0, 1, 2):
                yield self.streams[i], True, str(i).encode(), False
            yield self.streams[1], False, b"-ok", True
        elif len(self.streams) == 4:
            # The timer starts before client launch, so an immediate transfer
            # error cannot stand in for the first job's 1500 ms deadline.
            if self.mode == "muxtimeout" and time.monotonic() - self.started < 1.49:
                raise AssertionError("fourth request arrived before the first job's deadline")
            yield sid, True, b"3", False
            yield self.streams[2], False, b"-ok", True
            if self.mode not in ("muxcancel", "muxtimeout"):
                yield self.streams[0], False, b"-ok", True
            yield sid, False, b"-ok", True
