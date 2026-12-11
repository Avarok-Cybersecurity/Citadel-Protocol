#!/usr/bin/env python3
"""The far ends of `wasm_dropped_callbacks`: what a browser's WebSocket meets when a network drops.

Port 25531 accepts and hangs up without answering; 25532 accepts, answers nothing and hangs up
after a moment; 25533 is a WebSocket that echoes each binary message. 25529 stays closed. Prints
"ready" once every port listens, and runs until killed.
"""

import asyncio
import base64
import hashlib

HANGS_UP, STALLS, ECHOES = 25531, 25532, 25533
STALL_SECONDS = 0.5
WEBSOCKET_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
BINARY, CLOSE = 0x2, 0x8


async def hang_up(_reader, writer):
    writer.close()


async def stall(_reader, writer):
    await asyncio.sleep(STALL_SECONDS)
    writer.close()


async def echo(reader, writer):
    try:
        request = await reader.readuntil(b"\r\n\r\n")
        headers = dict(
            line.split(b": ", 1) for line in request.split(b"\r\n")[1:] if b": " in line
        )
        key = next(v for k, v in headers.items() if k.lower() == b"sec-websocket-key")
        accept = base64.b64encode(hashlib.sha1(key + WEBSOCKET_GUID).digest())
        writer.write(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
            b"Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n"
        )
        while True:
            opcode, length = await reader.readexactly(2)
            length &= 0x7F
            if length > 125:
                raise ValueError("the tests only send short messages")
            mask = await reader.readexactly(4)
            masked = await reader.readexactly(length)
            payload = bytes(b ^ mask[i % 4] for i, b in enumerate(masked))
            if opcode & 0xF in (BINARY, CLOSE):
                writer.write(bytes([opcode, length]) + payload)
                await writer.drain()
            if opcode & 0xF == CLOSE:
                break
    except (asyncio.IncompleteReadError, ConnectionError):
        # The browser went away, as a dropped stream does; the test judges its own end.
        pass
    finally:
        writer.close()


async def main():
    ends = [(HANGS_UP, hang_up), (STALLS, stall), (ECHOES, echo)]
    servers = [await asyncio.start_server(end, "127.0.0.1", port) for port, end in ends]
    print("ready", flush=True)
    await asyncio.gather(*(server.serve_forever() for server in servers))


asyncio.run(main())
