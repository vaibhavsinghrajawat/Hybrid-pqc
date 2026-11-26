import os
import socket
import threading

from hybridcrypt.channel import DecryptionError
from hybridcrypt.filetransfer import (
    T_DATA, T_END, T_FILE, T_TEXT, IncomingFile, TransferError, send_file,
)
from hybridcrypt.net import recv_frame, send_frame


def _receiver(sock, chan, out_dir, stop):
    cur = None
    try:
        while not stop.is_set():
            msg = chan.decrypt(recv_frame(sock))
            kind, body = msg[:1], msg[1:]
            if kind == T_TEXT:
                print(f"\n[peer] {body.decode('utf-8', 'replace')}")
            elif kind == T_FILE:
                if cur:
                    cur.abort()
                cur = IncomingFile(body, out_dir)
                print(f"\n[receiving {cur.name}, {cur.size} bytes]")
            elif kind == T_DATA:
                if cur is None:
                    raise TransferError("data without header")
                cur.add_chunk(body)
            elif kind == T_END:
                if cur is None:
                    raise TransferError("end without header")
                path = cur.finish(body)
                cur = None
                print(f"\n[saved {path}]")
            else:
                raise TransferError("unknown message type")
    except (DecryptionError, TransferError) as e:
        print(f"\n[security/transfer error: {e}]")
    except Exception:
        print("\n[connection closed, press Enter]")
    finally:
        if cur:
            cur.abort()
        stop.set()


def run_chat(sock, chan, out_dir="received"):
    stop = threading.Event()
    threading.Thread(target=_receiver, args=(sock, chan, out_dir, stop), daemon=True).start()
    print("Secure channel ready. Type a message, /send <path> to send a file, /quit to exit.")
    try:
        while not stop.is_set():
            line = input("> ").strip()
            if stop.is_set() or line == "/quit":
                break
            if not line:
                continue
            if line.startswith("/send "):
                path = os.path.expanduser(line[6:].strip().strip('"'))
                if not os.path.isfile(path):
                    print("no such file")
                    continue
                try:
                    send_file(chan, sock, path)
                    print("[sent]")
                except TransferError as e:
                    print(f"[error: {e}]")
            else:
                send_frame(sock, chan.encrypt(T_TEXT + line.encode("utf-8")))
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        stop.set()
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()
