"""
ROKY-IDPS Local SMTP Debug Server
-----------------------------------
Listens on 127.0.0.1:1025 and captures all incoming emails,
printing their full content and extracting the reset link to stdout.

Run this script in a separate terminal before using Forgot Password.
"""
import asyncio
import sys
import io
import re

# Force UTF-8 on Windows so print() never throws UnicodeEncodeError
if hasattr(sys.stdout, 'buffer'):
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace', line_buffering=True)


class LocalSMTPServer:
    def __init__(self, host='127.0.0.1', port=1025):
        self.host = host
        self.port = port

    async def handle_client(self, reader, writer):
        peername = writer.get_extra_info('peername')
        addr = f"{peername[0]}:{peername[1]}"
        print(f"\n[+] SMTP Connection from {addr}")

        writer.write(b"220 ROKY-IDPS Local SMTP Server Ready\r\n")
        await writer.drain()

        data_mode = False
        email_lines = []

        try:
            while True:
                line_bytes = await reader.readline()
                if not line_bytes:
                    break
                line = line_bytes.decode('utf-8', errors='replace')

                if data_mode:
                    if line.rstrip('\r\n') == '.':
                        data_mode = False
                        full_body = "".join(email_lines)

                        # Decode base64 body if needed
                        decoded_body = full_body
                        if 'Content-Transfer-Encoding: base64' in full_body or 'content-transfer-encoding: base64' in full_body.lower():
                            import base64, re as _re
                            # Extract the base64 payload (after the blank line separating headers from body)
                            parts = _re.split(r'\r?\n\r?\n', full_body, maxsplit=1)
                            if len(parts) == 2:
                                b64_data = parts[1].replace('\r\n', '').replace('\n', '').replace('\r', '')
                                try:
                                    decoded_body = parts[0] + "\n\n" + base64.b64decode(b64_data).decode('utf-8', errors='replace')
                                except Exception:
                                    pass

                        print("\n" + "=" * 60)
                        print("[MAIL] ROKY CAPTURED PASSWORD RESET EMAIL")
                        print("=" * 60)
                        print(decoded_body.strip())
                        print("=" * 60)

                        # Extract and prominently display the reset link
                        link_match = re.search(r'http[s]?://[^\s]+/reset-password/confirm/[^\s]+', decoded_body)
                        if link_match:
                            link = link_match.group(0).rstrip('.')
                            print("\n[RESET LINK] " + link)
                        print("=" * 60 + "\n")
                        sys.stdout.flush()

                        writer.write(b"250 OK Message queued\r\n")
                        await writer.drain()
                        email_lines = []
                    else:
                        email_lines.append(line)
                    continue

                raw_cmd = line.strip()
                cmd = raw_cmd.upper()

                if cmd.startswith("EHLO") or cmd.startswith("HELO"):
                    writer.write(b"250-localhost\r\n250-8BITMIME\r\n250 OK\r\n")
                elif cmd.startswith("MAIL FROM:"):
                    writer.write(b"250 OK\r\n")
                elif cmd.startswith("RCPT TO:"):
                    writer.write(b"250 OK\r\n")
                elif cmd == "DATA":
                    data_mode = True
                    writer.write(b"354 End with <CRLF>.<CRLF>\r\n")
                elif cmd == "QUIT":
                    writer.write(b"221 Goodbye\r\n")
                    await writer.drain()
                    break
                elif cmd in ("NOOP", "RSET"):
                    writer.write(b"250 OK\r\n")
                    if cmd == "RSET":
                        email_lines = []
                else:
                    writer.write(b"500 Command unrecognized\r\n")

                await writer.drain()

        except Exception as exc:
            print(f"[-] SMTP error: {exc}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
            print(f"[-] Connection from {addr} closed")

    async def start(self):
        try:
            server = await asyncio.start_server(
                self.handle_client, self.host, self.port
            )
        except OSError as exc:
            print(f"[-] Cannot bind port {self.port}: {exc}")
            sys.exit(1)

        print("\n" + "=" * 60)
        print(f"ROKY LOCAL SMTP SERVER LISTENING ON {self.host}:{self.port}")
        print("[*] Keep this terminal open to capture password reset links")
        print("[*] Run: python scripts/local_email_server.py")
        print("=" * 60 + "\n")
        # Flush immediately so subprocess readline() unblocks
        sys.stdout.flush()

        async with server:
            await server.serve_forever()


if __name__ == '__main__':
    try:
        asyncio.run(LocalSMTPServer().start())
    except KeyboardInterrupt:
        print("\n[*] ROKY SMTP Server stopped.")
