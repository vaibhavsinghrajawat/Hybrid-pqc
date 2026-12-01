"""Benchmark for hybridcrypt. Run from the project root:  python -m bench.run_bench"""
import json, os, platform, shutil, socket, statistics, struct, tempfile, threading, time

import oqs
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from hybridcrypt import kdf, kem, session, sign
from hybridcrypt.channel import Channel
from hybridcrypt.filetransfer import IncomingFile, T_DATA, T_END, T_FILE, send_file
from hybridcrypt.net import recv_frame, send_frame

RAW = (serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def timeit(fn, n):
    fn()                                   # warm-up
    xs = []
    for _ in range(n):
        t0 = time.perf_counter(); fn(); xs.append((time.perf_counter() - t0) * 1000)
    xs.sort()
    return {"mean": statistics.mean(xs), "median": statistics.median(xs),
            "p95": xs[int(0.95 * len(xs)) - 1], "std": statistics.pstdev(xs), "n": n}


def main():
    R = {"env": {"python": platform.python_version(), "platform": platform.platform(),
                 "cpu": next((l.split(":")[1].strip() for l in open("/proc/cpuinfo") if "model name" in l), "n/a"),
                 "cores": os.cpu_count(), "liboqs": oqs.oqs_version()}}
    N = 2000

    # ---------------- sizes ----------------
    xp = X25519PrivateKey.generate().public_key().public_bytes(*RAW)
    k = oqs.KeyEncapsulation("ML-KEM-768"); kpub = k.generate_keypair()
    ct, ss = oqs.KeyEncapsulation("ML-KEM-768").encap_secret(kpub)
    ed = Ed25519PrivateKey.generate(); edpub = ed.public_key().public_bytes(*RAW); edsig = ed.sign(b"m")
    s = oqs.Signature("ML-DSA-65"); spub = s.generate_keypair(); ssig = s.sign(b"m")
    R["sizes"] = {"x25519_pub": len(xp), "x25519_secret": 32, "mlkem_pub": len(kpub), "mlkem_ct": len(ct), "mlkem_secret": len(ss),
                  "mlkem_secret_key": k.details["length_secret_key"],
                  "ed25519_pub": len(edpub), "ed25519_sig": len(edsig),
                  "mldsa_pub": len(spub), "mldsa_sig": len(ssig), "mldsa_secret_key": s.details["length_secret_key"]}

    # ---------------- primitive timings (ms) ----------------
    P = {}
    P["x25519_keygen"] = timeit(lambda: X25519PrivateKey.generate().public_key(), N)
    a, b = X25519PrivateKey.generate(), X25519PrivateKey.generate(); bp = b.public_key()
    P["x25519_exchange"] = timeit(lambda: a.exchange(bp), N)

    def mk_keygen():
        with oqs.KeyEncapsulation("ML-KEM-768") as x: x.generate_keypair()
    P["mlkem_keygen"] = timeit(mk_keygen, N)
    def mk_encaps():
        with oqs.KeyEncapsulation("ML-KEM-768") as x: x.encap_secret(kpub)
    P["mlkem_encaps"] = timeit(mk_encaps, N)
    k2 = oqs.KeyEncapsulation("ML-KEM-768"); k2pub = k2.generate_keypair()
    ct2, _ = oqs.KeyEncapsulation("ML-KEM-768").encap_secret(k2pub)
    P["mlkem_decaps"] = timeit(lambda: k2.decap_secret(ct2), N)

    P["ed25519_sign"] = timeit(lambda: ed.sign(b"m" * 200), N)
    epub = ed.public_key(); esig = ed.sign(b"m" * 200)
    P["ed25519_verify"] = timeit(lambda: epub.verify(esig, b"m" * 200), N)
    def ds_keygen():
        with oqs.Signature("ML-DSA-65") as x: x.generate_keypair()
    P["mldsa_keygen"] = timeit(ds_keygen, N)
    P["mldsa_sign"] = timeit(lambda: s.sign(b"m" * 200), N)
    sig200 = s.sign(b"m" * 200)
    def ds_verify():
        with oqs.Signature("ML-DSA-65") as x: x.verify(b"m" * 200, sig200, spub)
    P["mldsa_verify"] = timeit(ds_verify, N)

    state, pubblob = kem.server_generate()
    reply, sx, sk = kem.client_encapsulate(pubblob)
    P["hybrid_kem_keygen"] = timeit(kem.server_generate, N)
    P["hybrid_kem_encaps"] = timeit(lambda: kem.client_encapsulate(pubblob), N)
    P["hybrid_kem_decaps"] = timeit(lambda: kem.server_decapsulate(state, reply), N)
    P["hkdf"] = timeit(lambda: kdf.derive_session_keys(sx, sk, b"t" * 2500), N * 3)
    priv, pub = sign.generate_identity(); hs = sign.sign(priv, b"m" * 1300)
    P["hybrid_sign"] = timeit(lambda: sign.sign(priv, b"m" * 1300), N)
    P["hybrid_verify"] = timeit(lambda: sign.verify(pub, b"m" * 1300, hs), N)
    R["primitives_ms"] = P

    # ---------------- AES-GCM throughput ----------------
    T = {}
    key = os.urandom(32); g = AESGCM(key)
    for label, size in [("1 KB", 1024), ("16 KB", 16384), ("64 KB", 65536), ("1 MB", 1 << 20), ("8 MB", 8 << 20)]:
        data = os.urandom(size); n = max(5, int(64e6 // size)) if size < (1 << 20) else 20
        t0 = time.perf_counter()
        for i in range(n):
            nonce = i.to_bytes(12, "big"); c = g.encrypt(nonce, data, b"a"); g.decrypt(nonce, c, b"a")
        dt = time.perf_counter() - t0
        T[label] = {"bytes": size, "mb_per_s_enc_dec": (2 * size * n) / dt / 1e6, "n": n}
    R["aesgcm"] = T

    # ---------------- handshake computation (both parties, single process, no network) ----------------
    nonce = os.urandom(32)
    def hs_hybrid():
        st, pb = kem.server_generate(); sg = sign.sign(priv, b"c" + nonce + pb)
        assert sign.verify(pub, b"c" + nonce + pb, sg)
        rp, x1, y1 = kem.client_encapsulate(pb); x2, y2 = kem.server_decapsulate(st, rp)
        kdf.derive_session_keys(x1, y1, nonce + pb + rp); kdf.derive_session_keys(x2, y2, nonce + pb + rp)
    def hs_classical():
        xs = X25519PrivateKey.generate(); pb = xs.public_key().public_bytes(*RAW)
        sg = ed.sign(b"c" + nonce + pb); epub.verify(sg, b"c" + nonce + pb)
        xc = X25519PrivateKey.generate(); rp = xc.public_key().public_bytes(*RAW)
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey as XP
        x1 = xc.exchange(xs.public_key()); x2 = xs.exchange(XP.from_public_bytes(rp))
        kdf.derive_session_keys(x1, b"", nonce + pb + rp); kdf.derive_session_keys(x2, b"", nonce + pb + rp)
    def hs_pq():
        with oqs.KeyEncapsulation("ML-KEM-768") as sv:
            pb = sv.generate_keypair(); sg = s.sign(b"c" + nonce + pb)
            with oqs.Signature("ML-DSA-65") as vv: assert vv.verify(b"c" + nonce + pb, sg, spub)
            with oqs.KeyEncapsulation("ML-KEM-768") as cl:
                rp, y1 = cl.encap_secret(pb)
            y2 = sv.decap_secret(rp)
        kdf.derive_session_keys(b"", y1, nonce + pb + rp); kdf.derive_session_keys(b"", y2, nonce + pb + rp)
    R["handshake_compute_ms"] = {"classical": timeit(hs_classical, 1000), "pq_only": timeit(hs_pq, 1000), "hybrid": timeit(hs_hybrid, 1000)}

    # ---------------- handshake bytes ----------------
    F = 4
    fin = 15 + 16
    z = R["sizes"]
    R["handshake_bytes"] = {
        "classical": {"c2s": F + 32 + (F + 32) + (F + fin), "s2c": (F + 32) + (F + 64) + (F + fin)},
        "pq_only":   {"c2s": F + 32 + (F + z["mlkem_ct"]) + (F + fin), "s2c": (F + z["mlkem_pub"]) + (F + z["mldsa_sig"]) + (F + fin)},
        "hybrid":    {"c2s": F + 32 + (F + 32 + z["mlkem_ct"]) + (F + fin),
                      "s2c": (F + 32 + z["mlkem_pub"]) + (F + 64 + z["mldsa_sig"]) + (F + fin)},
    }
    for v in R["handshake_bytes"].values(): v["total"] = v["c2s"] + v["s2c"]

    # measured bytes for the real hybrid handshake over a counting socket pair
    class Counter:
        def __init__(self, s): self.s, self.sent, self.recv_b = s, 0, 0
        def sendall(self, d): self.sent += len(d); self.s.sendall(d)
        def recv(self, n):
            d = self.s.recv(n); self.recv_b += len(d); return d
    cs, ss_ = socket.socketpair(); cc, sc = Counter(cs), Counter(ss_)
    out = {}
    th = threading.Thread(target=lambda: out.update(ch=session.accept(sc, priv))); th.start()
    session.connect(cc, pub); th.join()
    R["handshake_bytes_measured_hybrid"] = {"c2s": cc.sent, "s2c": sc.sent, "total": cc.sent + sc.sent}
    cs.close(); ss_.close()

    # ---------------- real TCP loopback handshake ----------------
    srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0)); srv.listen(5); port = srv.getsockname()[1]
    def server_loop():
        while True:
            try: c, _ = srv.accept()
            except OSError: return
            try: session.accept(c, priv)
            except Exception: pass
            c.close()
    threading.Thread(target=server_loop, daemon=True).start()
    def tcp_hs():
        sck = socket.create_connection(("127.0.0.1", port)); session.connect(sck, pub); sck.close()
    R["handshake_tcp_hybrid_ms"] = timeit(tcp_hs, 300)
    srv.close()

    # ---------------- encrypted file transfer over loopback TCP ----------------
    def pair_channels():
        a, b = os.urandom(32), os.urandom(32); return Channel(a, b), Channel(b, a)
    FT = {}
    for label, size in [("1 MB", 1 << 20), ("8 MB", 8 << 20), ("32 MB", 32 << 20)]:
        d = tempfile.mkdtemp(); p = os.path.join(d, "photo.jpg")
        open(p, "wb").write(os.urandom(size))
        res = {}
        for mode in ("encrypted", "plain"):
            times = []
            for rep in range(8):
                shutil.rmtree(os.path.join(d, "in"), ignore_errors=True)
                L = socket.socket(); L.bind(("127.0.0.1", 0)); L.listen(1); prt = L.getsockname()[1]
                ch_c, ch_s = pair_channels()
                def receiver():
                    c, _ = L.accept(); cur = None
                    while True:
                        fr = recv_frame(c)
                        if mode == "encrypted":
                            fr = ch_s.decrypt(fr)
                        t, body = fr[:1], fr[1:]
                        if t == T_FILE: cur = IncomingFile(body, os.path.join(d, "in"))
                        elif t == T_DATA: cur.add_chunk(body)
                        elif t == T_END:
                            cur.finish(body); break
                    c.close()
                th = threading.Thread(target=receiver); th.start()
                sk_ = socket.create_connection(("127.0.0.1", prt))
                t0 = time.perf_counter()
                if mode == "encrypted":
                    send_file(ch_c, sk_, p)
                else:
                    class Null:                      # same framing, no encryption
                        def encrypt(self, x): return x
                    send_file(Null(), sk_, p)
                th.join(); times.append(time.perf_counter() - t0)
                sk_.close(); L.close()
            times = times[1:]                        # drop first (warm-up) run
            med = statistics.median(times)
            res[mode] = {"seconds": med, "mb_per_s": size / med / 1e6, "runs": len(times)}
        chunks = -(-size // 65536)
        res["overhead_bytes"] = chunks * (4 + 1 + 16) + (4 + 1 + 8 + 16) + (4 + 1 + 16)   # frame hdr + type + tag per chunk; header and end frames (excluding file name and digest payload)
        res["overhead_pct"] = 100 * res["overhead_bytes"] / size
        FT[label] = {"bytes": size, **res}
    R["file_transfer"] = FT

    json.dump(R, open("bench/results.json", "w"), indent=2)
    print(json.dumps({k: R[k] for k in ("env", "sizes", "handshake_bytes", "handshake_bytes_measured_hybrid")}, indent=1))
    print(json.dumps(R["handshake_compute_ms"], indent=1)); print(json.dumps(R["handshake_tcp_hybrid_ms"]))
    print(json.dumps(R["file_transfer"], indent=1))


if __name__ == "__main__":
    main()
