#!/usr/bin/env python3
"""
setup_pki.py - Script de configuração (executado ANTES do arranque do sistema).

Subcomandos:
  iniciar   cria a CA, o material criptográfico de cada entidade, o registo,
            o ficheiro de permissões, a CRL vazia e a configuração inicial
            (simulada) de cada equipamento.
  revogar   revoga certificados de uma entidade e regenera a CRL.

Estrutura gerada (por omissão em ./dados):
  pki/ca.key, pki/ca.crt, pki/crl.pem, pki/revogados.json
  entidades/<id>/{tls,sig,enc}.{key,crt}     (enc só para administradores)
  entidades/controlador/{registo,permissoes}.json
  entidades/<equipamento>/config.json

Em produção a ca.key ficaria offline; aqui só este script a utiliza.

Chaves:
  tls  - ECDSA P-256   (autenticação TLS 1.3; clientAuth / serverAuth)
  sig  - Ed25519       (assinatura de comandos e resultados)
  enc  - RSA-3072      (cifra da chave de sessão dos resultados; só admins)
"""
import argparse
import ipaddress
import shutil
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import common as c

ORG = "CSR TP2"


def nome(cn, ou=None):
    attrs = [x509.NameAttribute(NameOID.ORGANIZATION_NAME, ORG)]
    if ou:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def criar_ca(raiz, dias):
    chave = ec.generate_private_key(ec.SECP256R1())
    agora = datetime.now(timezone.utc)
    n = nome("CA do sistema")
    cert = (x509.CertificateBuilder()
            .subject_name(n).issuer_name(n)
            .public_key(chave.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(agora - timedelta(minutes=5))
            .not_valid_after(agora + timedelta(days=dias * 5))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True) ## não precisa de CAs intermédias(path_length=0 proibe)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                chave.public_key()), critical=False)
            .sign(chave, hashes.SHA256()))
    c.guardar_chave(raiz / "pki" / "ca.key", chave)
    (raiz / "pki" / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return chave, cert


def emitir(ca_chave, ca_cert, cn, papel, chave, uso, dias, servidor=False):
    """Emite um certificado para `chave` com a utilização pretendida."""
    agora = datetime.now(timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(nome(cn, papel)).issuer_name(ca_cert.subject)
         .public_key(chave.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(agora - timedelta(minutes=5))
         .not_valid_after(agora + timedelta(days=dias))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
         .add_extension(x509.KeyUsage(
             digital_signature=uso in ("tls", "sig"),
             content_commitment=False,
             key_encipherment=(uso == "enc"),
             data_encipherment=False, key_agreement=False,
             key_cert_sign=False, crl_sign=False,
             encipher_only=False, decipher_only=False), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(
             chave.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
             ca_cert.public_key()), critical=False))
    if uso == "tls":
        eku = ExtendedKeyUsageOID.SERVER_AUTH if servidor else ExtendedKeyUsageOID.CLIENT_AUTH
        b = b.add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
        if servidor:
            b = b.add_extension(x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
    return b.sign(ca_chave, hashes.SHA256())


def gerar_entidade(raiz, ca_chave, ca_cert, ident, papel, dias):
    d = raiz / "entidades" / ident
    d.mkdir(parents=True, exist_ok=True)
    shutil.copy(raiz / "pki" / "ca.crt", d / "ca.crt")
    pedidos = [("tls", ec.generate_private_key(ec.SECP256R1()))]
    if papel in ("admin", "equipamento"):
        pedidos.append(("sig", ed25519.Ed25519PrivateKey.generate()))
    if papel == "admin":
        pedidos.append(("enc", rsa.generate_private_key(65537, 3072)))
    for uso, chave in pedidos:
        cert = emitir(ca_chave, ca_cert, ident, papel, chave, uso, dias,
                      servidor=(papel == "controlador"))
        c.guardar_chave(d / f"{uso}.key", chave)
        (d / f"{uso}.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def escrever_crl(raiz, ca_chave, ca_cert, revogados):
    agora = datetime.now(timezone.utc)
    b = (x509.CertificateRevocationListBuilder()
         .issuer_name(ca_cert.subject)
         .last_update(agora - timedelta(minutes=5))
         .next_update(agora + timedelta(days=365)))
    for r in revogados:
        b = b.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(int(r["serial"]))
            .revocation_date(agora - timedelta(minutes=1)).build())
    crl = b.sign(ca_chave, hashes.SHA256())
    (raiz / "pki" / "crl.pem").write_bytes(crl.public_bytes(serialization.Encoding.PEM))


def cmd_iniciar(a):
    raiz = Path(a.raiz)
    if raiz.exists() and any(raiz.iterdir()):
        if not a.forcar:
            sys.exit(f"{raiz} já existe; use --forcar para recriar tudo "
                     "(apaga as chaves e o estado atuais).")
        shutil.rmtree(raiz)
    (raiz / "pki").mkdir(parents=True)
    ca_chave, ca_cert = criar_ca(raiz, a.dias)
    registo = {}
    for ident in a.admins:
        registo[ident] = "admin"
    for ident in a.equipamentos:
        registo[ident] = "equipamento"
    for ident, papel in registo.items():
        if not c.RE_ID.match(ident):
            sys.exit(f"identificador inválido: {ident}")
    gerar_entidade(raiz, ca_chave, ca_cert, "controlador", "controlador", a.dias)
    for ident, papel in registo.items():
        print(f"  a gerar chaves e certificados de {ident} ({papel})")
        gerar_entidade(raiz, ca_chave, ca_cert, ident, papel, a.dias)
        if papel == "equipamento":     # configuração inicial simulada
            c.escrever_json(raiz / "entidades" / ident / "config.json",
                            {"hostname": ident, "eth0": "up", "vlan": "10"})
    perms = {}
    for item in a.perm:
        adm, _, equips = item.partition("=")
        perms[adm] = [e for e in equips.split(",") if e]
    for adm, equips in perms.items():
        if registo.get(adm) != "admin" or any(registo.get(e) != "equipamento" for e in equips):
            sys.exit(f"permissões inconsistentes: {adm}={equips}")
    c.escrever_json(raiz / "entidades" / "controlador" / "registo.json", registo)
    c.escrever_json(raiz / "entidades" / "controlador" / "permissoes.json", perms)
    c.escrever_json(raiz / "pki" / "revogados.json", [])
    escrever_crl(raiz, ca_chave, ca_cert, [])
    print(f"Pronto: {raiz}")


def cmd_revogar(a):
    raiz = Path(a.raiz)
    ca_chave = c.carregar_chave(raiz / "pki" / "ca.key")
    ca_cert = c.carregar_cert(raiz / "pki" / "ca.crt")
    rev = c.ler_json(raiz / "pki" / "revogados.json", [])
    tipos = ("tls", "sig", "enc") if a.tipo == "todos" else (a.tipo,)
    for t in tipos:
        f = raiz / "entidades" / a.id / f"{t}.crt"
        if not f.exists():
          print(" Entidade não encontrada/tipo")
            continue
        cert = c.carregar_cert(f)
        if not any(r["serial"] == str(cert.serial_number) for r in rev):
            rev.append({"serial": str(cert.serial_number), "id": a.id, "tipo": t,
                        "data": c.agora_iso()})
            print(f"  revogado: {a.id}/{t}")
    c.escrever_json(raiz / "pki" / "revogados.json", rev)
    escrever_crl(raiz, ca_chave, ca_cert, rev)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    sub = ap.add_subparsers(dest="cmd", required=True)
    i = sub.add_parser("iniciar")
    i.add_argument("--raiz", default="dados")
    i.add_argument("--forcar", action="store_true")
    i.add_argument("--dias", type=int, default=365, help="validade dos certificados")
    i.add_argument("--admins", nargs="+", default=["admin1", "admin2"])
    i.add_argument("--equipamentos", nargs="+",
                   default=["router-braga", "switch-porto", "ap-guimaraes"])
    i.add_argument("--perm", nargs="*",
                   default=["admin1=router-braga,switch-porto", "admin2=ap-guimaraes"],
                   help="formato admin=equip1,equip2")
    i.set_defaults(fn=cmd_iniciar)
    r = sub.add_parser("revogar")
    r.add_argument("id")
    r.add_argument("--tipo", choices=["tls", "sig", "enc", "todos"], default="todos")
    r.add_argument("--raiz", default="dados")
    r.set_defaults(fn=cmd_revogar)
    a = ap.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()
