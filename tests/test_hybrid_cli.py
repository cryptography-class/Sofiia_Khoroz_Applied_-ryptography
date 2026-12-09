"""CLI Лаб2: генерація ключів, шифрування для адресата, дешифрування, відмови."""
import filecmp
import os

import descli


def test_cli_hybrid_flow(tmp_path, capsys):
    d = str(tmp_path)
    for who, pw in (("a", "pa"), ("b", "pb")):
        assert descli.main(["rsa-genkey", "--out-public", f"{d}/{who}.pub.pem",
                            "--out-private", f"{d}/{who}.key.pem", "--password", pw]) == 0
    src = f"{d}/in.bin"
    with open(src, "wb") as fh:
        fh.write(os.urandom(3000))
    assert descli.main(["hybrid-encrypt", "--in", src, "--out", f"{d}/c.hyb",
                        "--recipient", f"{d}/b.pub.pem", "--algorithm", "aes-128", "--mode", "gcm"]) == 0
    assert descli.main(["hybrid-inspect", "--in", f"{d}/c.hyb"]) == 0
    assert descli.main(["hybrid-decrypt", "--in", f"{d}/c.hyb", "--out", f"{d}/out.bin",
                        "--private", f"{d}/b.key.pem", "--password", "pb"]) == 0
    assert filecmp.cmp(src, f"{d}/out.bin", shallow=False)
    assert descli.main(["hybrid-decrypt", "--in", f"{d}/c.hyb", "--out", f"{d}/x.bin",
                        "--private", f"{d}/a.key.pem", "--password", "pa"]) == 2
    assert descli.main(["hybrid-decrypt", "--in", f"{d}/c.hyb", "--out", f"{d}/x.bin",
                        "--private", f"{d}/b.key.pem", "--password", "bad"]) == 2
    assert not os.path.exists(f"{d}/x.bin")
    assert descli.main(["hybrid-encrypt", "--in", src, "--out", f"{d}/y.hyb",
                        "--recipient", f"{d}/b.pub.pem", "--algorithm", "des", "--mode", "gcm"]) == 2
    assert "Помилка" in capsys.readouterr().err


def test_cli_genkey_requires_password_decision(tmp_path):
    d = str(tmp_path)
    assert descli.main(["rsa-genkey", "--out-public", f"{d}/p.pem", "--out-private", f"{d}/k.pem"]) == 2
    assert not os.path.exists(f"{d}/k.pem")


def test_cli_gm_flow(tmp_path, capsys):
    d = str(tmp_path)
    assert descli.main(["gm-genkey", "--out-public", f"{d}/b.pub.pem",
                        "--out-private", f"{d}/b.key.pem", "--password", "pb"]) == 0
    assert descli.main(["rsa-genkey", "--out-public", f"{d}/r.pub.pem",
                        "--out-private", f"{d}/r.key.pem", "--no-password"]) == 0
    assert descli.main(["fingerprint", "--key", f"{d}/b.pub.pem"]) == 0
    assert "Goldwasser" in capsys.readouterr().out
    src = f"{d}/in.png"
    with open(src, "wb") as fh:
        fh.write(os.urandom(5000))
    assert descli.main(["hybrid-encrypt", "--in", src, "--out", f"{d}/c.hyb",
                        "--recipient", f"{d}/b.pub.pem", "--algorithm", "aes-256", "--mode", "gcm"]) == 0
    assert descli.main(["hybrid-inspect", "--in", f"{d}/c.hyb"]) == 0
    assert "Goldwasser-Micali" in capsys.readouterr().out
    assert descli.main(["hybrid-decrypt", "--in", f"{d}/c.hyb", "--out", f"{d}/out.png",
                        "--private", f"{d}/b.key.pem", "--password", "pb"]) == 0
    assert filecmp.cmp(src, f"{d}/out.png", shallow=False)
    assert descli.main(["hybrid-decrypt", "--in", f"{d}/c.hyb", "--out", f"{d}/x.png",
                        "--private", f"{d}/r.key.pem"]) == 2
    assert descli.main(["hybrid-decrypt", "--in", f"{d}/c.hyb", "--out", f"{d}/x.png",
                        "--private", f"{d}/b.key.pem", "--password", "bad"]) == 2
    assert not os.path.exists(f"{d}/x.png")
