"""CLI Лаб3: ключі підпису, довіра з відбитком, encrypt-sign, verify, decrypt, відмови."""
import filecmp
import os

import descli
import senccli


def test_cli_lab3_flow(tmp_path, capsys):
    d = str(tmp_path)
    for w in ("a", "b"):
        assert descli.main(["rsa-genkey", "--out-public", f"{d}/{w}.enc.pub.pem",
                            "--out-private", f"{d}/{w}.enc.key.pem", "--password", "p"]) == 0
        assert senccli.main(["genkey", "--out-public", f"{d}/{w}.sig.pub.pem",
                             "--out-private", f"{d}/{w}.sig.key.pem", "--password", "p"]) == 0
    capsys.readouterr()
    assert senccli.main(["fingerprint", "--key", f"{d}/a.sig.pub.pem"]) == 0
    fp = capsys.readouterr().out.split(":", 1)[1].strip()
    store = f"{d}/b.trust.json"
    # неправильний відбиток — ключ не додано
    assert senccli.main(["trust-add", "--store", store, "--name", "Alice",
                         "--key", f"{d}/b.sig.pub.pem", "--fingerprint", fp]) == 2
    assert senccli.main(["trust-add", "--store", store, "--name", "Alice",
                         "--key", f"{d}/a.sig.pub.pem", "--fingerprint", fp]) == 0
    assert senccli.main(["trust-list", "--store", store]) == 0

    src = f"{d}/in.bin"
    with open(src, "wb") as fh:
        fh.write(os.urandom(5000))
    senc = f"{d}/m.senc"
    assert senccli.main(["encrypt-sign", "--in", src, "--out", senc, "--recipient", f"{d}/b.enc.pub.pem",
                         "--sig-key", f"{d}/a.sig.key.pem", "--password", "p"]) == 0
    assert senccli.main(["verify", "--in", senc, "--store", store]) == 0
    assert senccli.main(["inspect", "--in", senc]) == 0
    log = f"{d}/replay.log"
    args = ["decrypt", "--in", senc, "--store", store, "--private", f"{d}/b.enc.key.pem",
            "--password", "p", "--replay-log", log]
    assert senccli.main(args + ["--out", f"{d}/out.bin"]) == 0
    assert filecmp.cmp(src, f"{d}/out.bin", shallow=False)
    assert senccli.main(args + ["--out", f"{d}/again.bin"]) == 2  # повтор
    assert not os.path.exists(f"{d}/again.bin")

    data = bytearray(open(senc, "rb").read())
    data[-1] ^= 1
    open(f"{d}/bad.senc", "wb").write(bytes(data))
    assert senccli.main(["verify", "--in", f"{d}/bad.senc", "--store", store]) == 2
    # підпис Боба невідомий у його ж списку (там лише Аліса)
    assert senccli.main(["encrypt-sign", "--in", src, "--out", f"{d}/b.senc", "--recipient", f"{d}/b.enc.pub.pem",
                         "--sig-key", f"{d}/b.sig.key.pem", "--password", "p"]) == 0
    assert senccli.main(["verify", "--in", f"{d}/b.senc", "--store", store]) == 2
    assert senccli.main(["genkey", "--out-public", f"{d}/x.pem", "--out-private", f"{d}/y.pem",
                         "--password", "p", "--profile", "rsa-pss"]) == 0
    assert "ВІДХИЛЕНО" in capsys.readouterr().err
