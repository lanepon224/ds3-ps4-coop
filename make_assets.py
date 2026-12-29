"""Build step: src/core/ds3_files.S + ds3_files.inc from share/files, and a fresh RSA key (share/key, never commit) as ds3_key.inc."""
import hashlib, json, pathlib, subprocess, sys
W = pathlib.Path(__file__).resolve().parent; C = W / "shadNet-PS4/src/core"; K = W / "key"; K.mkdir(exist_ok=True); ssl = sys.argv[1] if len(sys.argv) > 1 else "openssl"
if not (K / "server.key").exists():
    subprocess.run([ssl, "genrsa", "-traditional", "-out", str(K / "server.key"), "2048"], check=True, capture_output=True)
    subprocess.run([ssl, "rsa", "-in", str(K / "server.key"), "-RSAPublicKey_out", "-out", str(K / "public.key")], check=True, capture_output=True)
priv, pub = ((K / n).read_text().replace("\r", "") for n in ("server.key", "public.key"))
assert priv.startswith("-----BEGIN RSA PRIVATE KEY-----") and pub.startswith("-----BEGIN RSA PUBLIC KEY-----\n") and len(pub) == 426, len(pub)
(C / "ds3_key.inc").write_text("static constexpr char PRIVATE_KEY[] = R\"PEM(%s)PEM\";\nstatic constexpr char PUBLIC_KEY[] = R\"PEM(%s)PEM\";\n" % (priv, pub), newline="\n")
I = json.loads((W / "files/index.json").read_text()); S, T = [".section .rodata"], []
for n, e in enumerate(I):
    name = e["game"].split("/")[-1]; src = next(p for d in ("event", "talk") for p in [W.parent / "ps4-files" / d / name] if p.exists()) if (W.parent / "ps4-files").exists() else None
    if src: e["sha1"] = hashlib.sha1(src.read_bytes()).hexdigest()
    S += [".balign 16", ".globl ds3_diff_%d" % n, "ds3_diff_%d:" % n, ".incbin \"%s\"" % (W / "files" / (name + ".diff")).as_posix()]
    T.append("{\"/%s\", \"%s\", %d, ds3_diff_%d}," % (e["game"], e["sha1"], e["size"], n))
(W / "files/index.json").write_text(json.dumps(I, indent=1)); (C / "ds3_files.S").write_text("\n".join(S) + "\n", newline="\n")
(C / "ds3_files.inc").write_text("extern \"C\" {\n" + "".join("extern const unsigned char ds3_diff_%d[];\n" % n for n in range(len(I))) + "}\nstatic constexpr struct {\n    const char *path, *sha1;\n    unsigned size;\n    const unsigned char* diff;\n} CHANGED_FILES[] = {\n    " + "\n    ".join(T) + "\n};\n", newline="\n")
print("assets ok", len(I), "files, key", len(priv), len(pub))