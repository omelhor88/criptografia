#!/usr/bin/env python3
"""
testes.py - Testes de ponta a ponta, incluindo cenários de ataque.

Cria uma instalação temporária, arranca o controlador e executa os cenários.
Os ataques do "controlador malicioso" são simulados editando diretamente o
ficheiro estado.json (o controlador relê-o a cada pedido).

Uso:  python testes.py
"""
import copy
import os
import shutil
import ssl
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

import common as c

AQUI = Path(__file__).resolve().parent
PY = sys.executable
resultados = []


def porta_livre():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Ambiente:
    def __init__(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="csr_testes_"))
        self.raiz = self.tmp / "dados"
        self.porta = porta_livre()
        subprocess.run([PY, AQUI / "setup_pki.py", "iniciar", "--raiz", self.raiz],
                       check=True, capture_output=True)
        self.proc = subprocess.Popen(
            [PY, AQUI / "controlador.py", "--raiz", self.raiz, "--porta", str(self.porta)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(1.5)

    def fechar(self):
        self.proc.terminate()
        self.proc.wait(timeout=5)
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run(self, script, ident, *args):
        return subprocess.run(
            [PY, AQUI / script, "--raiz", self.raiz, "--porta", str(self.porta),
             "--id", ident, *args], capture_output=True, text=True)

    def adm(self, ident, *args):
        return self._run("admin.py", ident, *args)

    def eq(self, ident, *args):
        return self._run("equipamento.py", ident, *args)

    # estado do controlador (acesso "de dentro", como um controlador malicioso)
    @property
    def f_estado(self):
        return self.raiz / "entidades" / "controlador" / "estado.json"

    def estado(self):
        return c.ler_json(self.f_estado)

    def gravar(self, e):
        c.escrever_json(self.f_estado, e)

    def cfg(self, ident):
        return c.ler_json(self.raiz / "entidades" / ident / "config.json")


def teste(nome, condicao, detalhe=""):
    resultados.append((nome, bool(condicao)))
    print(f"[{'OK' if condicao else 'FALHA'}] {nome}" + (f"  ({detalhe})" if detalhe and not condicao else ""))


def id_do_envio(saida):
    return int(saida.split()[1])


def main():
    A = Ambiente()
    try:
        # ---------------------------------------------------------------- 1
        print("\n== 1. Fluxo normal ==")
        r1 = A.adm("admin1", "enviar", "router-braga", "set vlan 20")
        r2 = A.adm("admin1", "enviar", "router-braga", "get vlan")
        r3 = A.adm("admin1", "enviar", "router-braga", "show")
        teste("administrador envia 3 comandos", all(r.returncode == 0 for r in (r1, r2, r3)),
              r1.stderr)
        i1, i2, i3 = (id_do_envio(r.stdout) for r in (r1, r2, r3))
        out = A.eq("router-braga", "obter_pendentes")
        teste("equipamento executa os 3 comandos", out.stdout.count("[EXECUTADO]") == 3, out.stdout + out.stderr)
        teste("set alterou a configuração (vlan=20)", A.cfg("router-braga")["vlan"] == "20")
        teste("antes do reporte o estado ainda é 'pendente'",
              "pendente" in A.adm("admin1", "listar").stdout)
        for i in (i1, i2, i3):
            A.eq("router-braga", f"reportar_{i}")
        lista = A.adm("admin1", "listar").stdout
        teste("após reportar, estado 'executado'", lista.count("executado") == 3, lista)
        res_get = A.adm("admin1", f"resultado_{i2}")
        teste("resultado de 'get' decifrado e verificado",
              "verificação:    OK" in res_get.stdout and res_get.stdout.rstrip().endswith("20"),
              res_get.stdout + res_get.stderr)
        res_show = A.adm("admin1", f"resultado_{i3}").stdout
        teste("resultado de 'show' contém a configuração", '"hostname": "router-braga"' in res_show)
        res_set = A.adm("admin1", f"resultado_{i1}").stdout
        teste("resultado de 'set' é OK", res_set.rstrip().endswith("OK"))
        e = A.eq("router-braga", "sincronizar")
        teste("sem novos comandos nada é executado de novo", "0 comando(s)" in e.stdout, e.stdout)

        # ordem por timestamp
        a = id_do_envio(A.adm("admin1", "enviar", "switch-porto", "set x 1").stdout)
        b = id_do_envio(A.adm("admin1", "enviar", "switch-porto", "set x 2").stdout)
        A.eq("switch-porto", "sincronizar")
        teste("comandos executados pela ordem do timestamp (x=2)", A.cfg("switch-porto")["x"] == "2")

        # ---------------------------------------------------------------- 2
        print("\n== 2. Controlo de acesso ==")
        r = A.adm("admin1", "enviar", "ap-guimaraes", "show")
        teste("admin1 NÃO pode enviar para ap-guimaraes (sem permissão)",
              r.returncode != 0 and "403" in r.stderr, r.stderr)
        r = A.adm("admin2", f"resultado_{i2}")
        teste("admin2 não vê o resultado de um comando de admin1", r.returncode != 0 and "404" in r.stderr)
        r = A.adm("admin2", f"cancelar_{i2}")
        teste("admin2 não pode cancelar comandos de admin1", r.returncode != 0 and "404" in r.stderr)
        teste("admin2 só lista os seus comandos", "(sem comandos)" in A.adm("admin2", "listar").stdout)
        c_ap = id_do_envio(A.adm("admin2", "enviar", "ap-guimaraes", "set ssid casa").stdout)
        out = A.eq("router-braga", "obter_pendentes")
        teste("router-braga não recebe comandos de outro equipamento",
              "0 comando(s)" in out.stdout and "ap-guimaraes" not in out.stdout, out.stdout)
        r = A.eq("router-braga", f"reportar_{c_ap}")
        teste("equipamento não consegue reportar o comando de outro", "não há resultado local" in r.stdout)
        # tentativa direta (cliente de baixo nível) de reportar o comando de outro equipamento
        cli = c.Cliente(A.raiz, "router-braga", "127.0.0.1", A.porta)
        est, _ = cli.pedir("POST", f"/equip/reportar/{c_ap}", {"bundle": {}})
        teste("pedido direto a /equip/reportar de outro equipamento -> 404", est == 404, str(est))
        cli_adm = c.Cliente(A.raiz, "admin1", "127.0.0.1", A.porta)
        est, _ = cli_adm.pedir("POST", "/equip/obter_pendentes", {})
        teste("administrador não pode usar rotas de equipamento -> 403", est == 403, str(est))
        # forjar id_admin: admin2 assina como se fosse admin1
        d2 = A.raiz / "entidades" / "admin2"
        enc = c.carregar_cert(d2 / "enc.crt")
        payload = {"v": 1, "id_admin": "admin1", "id_equipamento": "router-braga",
                   "instrucao": "show", "nonce": os.urandom(16).hex(),
                   "emitido_em": c.agora_iso(), "fp_cifra": c.impressao_digital(enc)}
        env = {"payload": payload,
               "assinatura": c.assinar(c.carregar_chave(d2 / "sig.key"), c.DOM_CMD, payload),
               "cert_assinatura": c.cert_para_pem(c.carregar_cert(d2 / "sig.crt")),
               "cert_cifra": c.cert_para_pem(enc)}
        est, resp = c.Cliente(A.raiz, "admin2", "localhost", A.porta).pedir(
            "POST", "/admin/enviar", {"envelope": env})
        teste("admin2 não consegue enviar comandos em nome de admin1", est == 400, f"{est} {resp}")

        # ---------------------------------------------------------------- 3
        print("\n== 3. Autenticação das entidades (TLS mútuo) ==")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(A.raiz / "pki" / "ca.crt"))
        falhou = False
        try:
            import http.client
            h = http.client.HTTPSConnection("localhost", A.porta, context=ctx, timeout=10)
            h.request("GET", "/admin/listar")
            h.getresponse().read()
        except (ssl.SSLError, OSError):
            falhou = True
        teste("cliente SEM certificado é recusado", falhou)
        # certificado válido mas de outra CA
        rogue = A.tmp / "rogue"
        subprocess.run([PY, AQUI / "setup_pki.py", "iniciar", "--raiz", rogue],
                       check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(A.raiz / "pki" / "ca.crt"))   # confia na CA verdadeira
        ctx.load_cert_chain(rogue / "entidades" / "admin1" / "tls.crt",
                            rogue / "entidades" / "admin1" / "tls.key")
        falhou = False
        try:
            h = http.client.HTTPSConnection("localhost", A.porta, context=ctx, timeout=10)
            h.request("GET", "/admin/listar")
            h.getresponse().read()
        except (ssl.SSLError, OSError):
            falhou = True
        teste("certificado de cliente emitido por outra CA é recusado", falhou)
        # servidor falso: o cliente recusa
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(rogue / "pki" / "ca.crt"))   # CA errada
        falhou = False
        try:
            h = http.client.HTTPSConnection("localhost", A.porta, context=ctx, timeout=10)
            h.request("GET", "/admin/listar")
        except (ssl.SSLError, OSError):
            falhou = True
        teste("cliente recusa servidor cujo certificado não vem da sua CA", falhou)
        # entidade com certificado válido mas não registada
        reg = A.raiz / "entidades" / "controlador" / "registo.json"
        original = c.ler_json(reg)
        sem = dict(original)
        sem.pop("admin2")
        c.escrever_json(reg, sem)
        r = A.adm("admin2", "listar")
        teste("entidade não registada é recusada", r.returncode != 0 and "403" in r.stderr, r.stderr)
        c.escrever_json(reg, original)

        # ---------------------------------------------------------------- 4
        print("\n== 4. Controlador malicioso: autenticidade e integridade dos comandos ==")
        base = id_do_envio(A.adm("admin1", "enviar", "router-braga", "set vlan 99").stdout)
        e0 = A.estado()
        # a) altera a instrução
        e = copy.deepcopy(e0)
        e["comandos"][str(base)]["envelope"]["payload"]["instrucao"] = "set vlan 666"
        e["comandos"][str(base)]["instrucao"] = "set vlan 666"
        A.gravar(e)
        out = A.eq("router-braga", "obter_pendentes")
        teste("instrução alterada pelo controlador é rejeitada", "[REJEITADO]" in out.stdout and
              "assinatura inválida" in out.stdout and A.cfg("router-braga")["vlan"] == "20", out.stdout)
        # b) redireciona para outro equipamento
        e = copy.deepcopy(e0)
        e["comandos"][str(base)]["id_equipamento"] = "switch-porto"
        A.gravar(e)
        out = A.eq("switch-porto", "obter_pendentes")
        teste("comando redirecionado para outro equipamento é rejeitado",
              "destinado a outro equipamento" in out.stdout and A.cfg("switch-porto")["vlan"] == "10", out.stdout)
        # c) comando forjado com chave e certificado auto-assinados
        chave = ed25519.Ed25519PrivateKey.generate()
        agora = datetime.now(timezone.utc)
        nome = x509.Name([x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "admin"),
                          x509.NameAttribute(NameOID.COMMON_NAME, "admin1")])
        falso = (x509.CertificateBuilder().subject_name(nome).issuer_name(nome)
                 .public_key(chave.public_key()).serial_number(1)
                 .not_valid_before(agora - timedelta(days=1))
                 .not_valid_after(agora + timedelta(days=1))
                 .sign(rsa.generate_private_key(65537, 2048), hashes.SHA256()))
        enc = c.carregar_cert(A.raiz / "entidades" / "admin1" / "enc.crt")
        pl = {"v": 1, "id_admin": "admin1", "id_equipamento": "router-braga",
              "instrucao": "set hostname pwned", "nonce": os.urandom(16).hex(),
              "emitido_em": c.agora_iso(), "fp_cifra": c.impressao_digital(enc)}
        e = copy.deepcopy(e0)
        e["comandos"][str(base)]["envelope"] = {
            "payload": pl, "assinatura": c.assinar(chave, c.DOM_CMD, pl),
            "cert_assinatura": c.cert_para_pem(falso),
            "cert_cifra": c.cert_para_pem(enc)}
        e["comandos"][str(base)]["instrucao"] = pl["instrucao"]
        A.gravar(e)
        out = A.eq("router-braga", "obter_pendentes")
        teste("comando forjado (certificado não emitido pela CA) é rejeitado",
              "não emitido pela CA" in out.stdout and A.cfg("router-braga")["hostname"] == "router-braga", out.stdout)
        A.gravar(e0)
        # d) o equipamento também recusa certificados de outro papel (admin->equipamento)
        sig_eq = c.carregar_cert(A.raiz / "entidades" / "switch-porto" / "sig.crt")
        e = copy.deepcopy(e0)
        e["comandos"][str(base)]["envelope"]["cert_assinatura"] = c.cert_para_pem(sig_eq)
        A.gravar(e)
        out = A.eq("router-braga", "obter_pendentes")
        teste("certificado de equipamento não vale como certificado de admin",
              "[REJEITADO]" in out.stdout, out.stdout)
        A.gravar(e0)

        # ---------------------------------------------------------------- 5
        print("\n== 5. Anti-repetição ==")
        out = A.eq("router-braga", "obter_pendentes")           # executa 'set vlan 99'
        teste("comando legítimo executado uma vez", A.cfg("router-braga")["vlan"] == "99", out.stdout)
        A.eq("router-braga", f"reportar_{base}")
        A.adm("admin1", "enviar", "router-braga", "set vlan 30")
        A.eq("router-braga", "sincronizar")
        teste("configuração evoluiu para vlan=30", A.cfg("router-braga")["vlan"] == "30")
        # (a) o controlador volta a marcar o comando antigo como pendente
        e = A.estado()
        e["comandos"][str(base)]["estado"] = "pendente"
        e["comandos"][str(base)]["resultado"] = None
        A.gravar(e)
        out = A.eq("router-braga", "obter_pendentes")
        teste("reentrega do MESMO comando não é executada outra vez",
              "[JÁ EXECUTADO]" in out.stdout and A.cfg("router-braga")["vlan"] == "30", out.stdout)
        # (b) o controlador copia o comando assinado com um id_cmd novo
        e = A.estado()
        copia = copy.deepcopy(e["comandos"][str(base)])
        novo = e["proximo_id"]
        copia["id_cmd"] = novo
        copia["estado"] = "pendente"
        copia["resultado"] = None
        copia["timestamp"] = c.agora_iso()
        e["comandos"][str(novo)] = copia
        e["proximo_id"] = novo + 1
        e["comandos"][str(base)]["estado"] = "executado"
        A.gravar(e)
        out = A.eq("router-braga", "obter_pendentes")
        teste("cópia válida reenviada com novo id_cmd NÃO é executada",
              "[REPETIÇÃO IGNORADA]" in out.stdout and A.cfg("router-braga")["vlan"] == "30", out.stdout)
        # (c) atacante repete o pedido de envio à letra (mesmo envelope) -> nonce repetido
        envelope = A.estado()["comandos"][str(base)]["envelope"]
        est, resp = c.Cliente(A.raiz, "admin1", "localhost", A.porta).pedir(
            "POST", "/admin/enviar", {"envelope": envelope})
        teste("controlador recusa o mesmo envelope enviado duas vezes (nonce)", est == 409, f"{est} {resp}")
        # (d) o estado local persiste: um novo processo continua a recusar
        teste("nonces executados persistem em disco",
              len(c.ler_json(A.raiz / "entidades" / "router-braga" / "estado.json")["executados"]) >= 5)

        # ---------------------------------------------------------------- 6
        print("\n== 6. Confidencialidade e autenticidade dos resultados ==")
        bruto = A.f_estado.read_text(encoding="utf-8")
        teste("o estado do controlador NÃO contém o resultado em claro",
              '"hostname": "router-braga"' not in bruto and "eth0" not in bruto and "vlan\\\": \\\"" not in bruto)
        # o controlador (com a chave TLS dele) não consegue decifrar: não tem a chave enc do admin
        e0 = A.estado()
        bundle = e0["comandos"][str(i3)]["resultado"]
        try:
            chave_ctrl = rsa.generate_private_key(65537, 3072)       # qualquer chave que não seja a do admin
            c.abrir_resultado(bundle, c.Confianca(A.raiz), chave_ctrl,
                              {"id_cmd": i3, "id_admin": "admin1", "id_equipamento": "router-braga",
                               "cmd_digest": bundle["dados"]["cmd_digest"]})
            ok = False
        except c.ErroSeguranca:
            ok = True
        teste("sem a chave privada do administrador não é possível decifrar", ok)
        # a) adultera o texto cifrado
        e = copy.deepcopy(e0)
        cf = bytearray(c.b64d(e["comandos"][str(i3)]["resultado"]["dados"]["cifra"]))
        cf[0] ^= 1
        e["comandos"][str(i3)]["resultado"]["dados"]["cifra"] = c.b64e(bytes(cf))
        A.gravar(e)
        r = A.adm("admin1", f"resultado_{i3}")
        teste("resultado adulterado é detetado pelo administrador",
              r.returncode == 2 and "VERIFICAÇÃO FALHOU" in r.stderr, r.stderr)
        # b) troca resultados entre dois comandos
        e = copy.deepcopy(e0)
        e["comandos"][str(i2)]["resultado"], e["comandos"][str(i3)]["resultado"] = (
            e["comandos"][str(i3)]["resultado"], e["comandos"][str(i2)]["resultado"])
        A.gravar(e)
        r = A.adm("admin1", f"resultado_{i2}")
        teste("resultado de outro comando (trocado) é detetado",
              r.returncode == 2 and "não corresponde ao comando" in r.stderr, r.stderr)
        # c) resultado forjado pelo controlador (assina com a chave de outro equipamento)
        e = copy.deepcopy(e0)
        sw = A.raiz / "entidades" / "switch-porto"
        forj = c.selar_resultado(
            "ERRO falso", {"id_cmd": i3, "id_admin": "admin1", "id_equipamento": "router-braga",
                           "cmd_digest": e0["comandos"][str(i3)]["resultado"]["dados"]["cmd_digest"],
                           "instrucao": "show"},
            c.carregar_cert(A.raiz / "entidades" / "admin1" / "enc.crt"),
            c.carregar_chave(sw / "sig.key"), c.carregar_cert(sw / "sig.crt"))
        e["comandos"][str(i3)]["resultado"] = forj
        A.gravar(e)
        r = A.adm("admin1", f"resultado_{i3}")
        teste("resultado assinado por OUTRO equipamento é rejeitado",
              r.returncode == 2 and "outra entidade" in r.stderr, r.stderr)
        # d) comando devolvido ao admin diferente do que enviou
        e = copy.deepcopy(e0)
        e["comandos"][str(i2)]["envelope"] = copy.deepcopy(e0["comandos"][str(i1)]["envelope"])
        A.gravar(e)
        r = A.adm("admin1", f"resultado_{i2}")
        teste("admin deteta que o comando devolvido não é o que enviou",
              r.returncode == 2, r.stderr)
        A.gravar(e0)
        r = A.adm("admin1", f"resultado_{i2}")
        teste("com o estado original tudo volta a verificar", "verificação:    OK" in r.stdout)

        # Sem o registo local, o administrador não deve confiar no mapeamento
        # entre o ID atribuído pelo controlador e o comando originalmente enviado.
        f_local = A.raiz / "entidades" / "admin1" / "comandos_enviados.json"
        reg_local = c.ler_json(f_local, {})
        reg_sem_i2 = dict(reg_local)
        reg_sem_i2.pop(str(i2), None)
        c.escrever_json(f_local, reg_sem_i2)
        r = A.adm("admin1", f"resultado_{i2}")
        teste("resultado recusado quando falta o registo local",
              r.returncode == 2 and "registo local" in r.stderr, r.stderr)
        c.escrever_json(f_local, reg_local)

        # Execução concorrente: duas instâncias do mesmo equipamento consultam
        # simultaneamente. O bloqueio local deve permitir uma única execução.
        print("\n== 6b. Concorrência no equipamento ==")
        concurrent_id = id_do_envio(
            A.adm("admin1", "enviar", "switch-porto", "set concurrent 1").stdout)
        cmd_eq = [PY, str(AQUI / "equipamento.py"), "--raiz", str(A.raiz),
                  "--porta", str(A.porta), "--id", "switch-porto", "obter_pendentes"]
        p1 = subprocess.Popen(cmd_eq, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        p2 = subprocess.Popen(cmd_eq, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        o1, e1 = p1.communicate(timeout=30)
        o2, e2 = p2.communicate(timeout=30)
        execucoes = (o1 + o2).count("[EXECUTADO]")
        teste("duas instâncias simultâneas executam o mesmo comando apenas uma vez",
              p1.returncode == 0 and p2.returncode == 0 and execucoes == 1,
              f"{o1}{e1}{o2}{e2}")
        A.eq("switch-porto", f"reportar_{concurrent_id}")

        # ---------------------------------------------------------------- 7
        print("\n== 7. Cancelamento ==")
        cx = id_do_envio(A.adm("admin1", "enviar", "switch-porto", "set y 1").stdout)
        r = A.adm("admin1", f"cancelar_{cx}")
        teste("cancelar comando pendente", r.returncode == 0 and "cancelado" in r.stdout, r.stderr)
        out = A.eq("switch-porto", "obter_pendentes")
        teste("comando cancelado não é entregue", "0 comando(s)" in out.stdout and "y" not in A.cfg("switch-porto"), out.stdout)
        r = A.adm("admin1", f"cancelar_{cx}")
        teste("não se cancela duas vezes / só pendentes", r.returncode != 0 and "409" in r.stderr)
        r = A.adm("admin1", f"cancelar_{i2}")
        teste("não se cancela comando já executado", r.returncode != 0 and "409" in r.stderr)

        # Depois de disponibilizado ao equipamento, o cancelamento tem de ser
        # recusado para não indicar "cancelado" algo que pode já ter sido executado.
        entregue_id = id_do_envio(
            A.adm("admin1", "enviar", "switch-porto", "set delivered 1").stdout)
        A.eq("switch-porto", "obter_pendentes")
        r = A.adm("admin1", f"cancelar_{entregue_id}")
        teste("não se cancela comando já disponibilizado ao equipamento",
              r.returncode != 0 and "409" in r.stderr, r.stderr)
        A.eq("switch-porto", f"reportar_{entregue_id}")

        # ---------------------------------------------------------------- 8
        print("\n== 8. Validação de instruções ==")
        for instr in ("reboot", "set vlan", "get", "show tudo", "set a b" + "x" * 100, "set a\tb", "set 'a b",
                      "delete x", "get a b"):
            r = A.adm("admin1", "enviar", "router-braga", instr)
            teste(f"instrução inválida recusada: {instr[:25]!r}", r.returncode != 0 and "ERRO" in r.stderr)

        # ---------------------------------------------------------------- 9
        print("\n== 9. Revogação de chaves ==")
        subprocess.run([PY, AQUI / "setup_pki.py", "revogar", "admin2", "--raiz", A.raiz],
                       check=True, capture_output=True)
        r = A.adm("admin2", "listar")
        teste("admin com certificado revogado é recusado pelo controlador",
              r.returncode != 0 and "revogado" in r.stderr, r.stderr)
        # admin1: revoga apenas a chave de assinatura -> equipamentos deixam de aceitar comandos antigos
        ok_id = id_do_envio(A.adm("admin1", "enviar", "router-braga", "set z 1").stdout)
        subprocess.run([PY, AQUI / "setup_pki.py", "revogar", "admin1", "--tipo", "sig", "--raiz", A.raiz],
                       check=True, capture_output=True)
        out = A.eq("router-braga", "obter_pendentes")
        teste("equipamento rejeita comando cuja chave de assinatura foi revogada",
              "revogado" in out.stdout and "z" not in A.cfg("router-braga"), out.stdout)
        # ---------------------------------------------------------------- 10
        print("\n== 10. Chaves privadas protegidas em disco ==")

        chaves = [
            A.raiz / "entidades" / "admin1" / f
            for f in ("tls.key", "sig.key", "enc.key")
        ]

        if os.name == "nt":
            # No Windows, as permissões são geridas através de ACLs,
            # pelo que a verificação POSIX de 0600 não se aplica.
            teste(
                "ficheiros de chave privada existem e não estão vazios",
                all(f.is_file() and f.stat().st_size > 0 for f in chaves)
            )
        else:
            # Em Linux/macOS, verificar as permissões 0600.
            modos = [
                oct(f.stat().st_mode & 0o777)
                for f in chaves
            ]
            teste(
                "ficheiros de chave privada com permissões 0600",
                all(m == "0o600" for m in modos),
                str(modos)
            )

    finally:
        A.fechar()

    falhas = [n for n, ok in resultados if not ok]
    print(f"\n{len(resultados) - len(falhas)}/{len(resultados)} testes passaram")
    if falhas:
        print("Falharam:", *falhas, sep="\n  - ")
        sys.exit(1)


if __name__ == "__main__":
    main()
