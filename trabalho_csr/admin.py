#!/usr/bin/env python3
"""
admin.py - Cliente do administrador (linha de comandos).

Funções:
  enviar <equipamento> "<instrução>"   assina e envia um comando
  listar                               lista os comandos enviados por este admin
  resultado_<id_cmd>  (ou resultado <id_cmd>)   obtém, verifica e decifra o resultado
  cancelar_<id_cmd>   (ou cancelar <id_cmd>)    cancela um comando pendente

Exemplos:
  python admin.py --id admin1 enviar router-braga "set vlan 20"
  python admin.py --id admin1 listar
  python admin.py --id admin1 resultado_1
"""
import argparse
import re
import secrets
import sys
from pathlib import Path

import common as c


def erro(msg, codigo=1):
    print(f"ERRO: {msg}", file=sys.stderr)
    sys.exit(codigo)


class Admin:
    def __init__(self, raiz, ident, host, porta):
        self.id = ident
        self.raiz = Path(raiz)
        self.dir = self.raiz / "entidades" / ident
        if not self.dir.exists():
            erro(f"administrador desconhecido: {ident}")
        self.confianca = c.Confianca(self.raiz)
        self.cli = c.Cliente(self.raiz, ident, host, porta)
        self.registo_local = self.dir / "comandos_enviados.json"

    def _pedir(self, metodo, caminho, corpo=None):
        try:
            estado, obj = self.cli.pedir(metodo, caminho, corpo)
        except OSError as e:
            erro(f"não foi possível comunicar com o controlador: {e}")
        if estado != 200:
            erro(f"o controlador recusou o pedido ({estado}): {obj.get('erro')}")
        return obj

    # -- enviar ---------------------------------------------------------------
    def enviar(self, equipamento, instrucao):
        try:
            c.validar_instrucao(instrucao) ## função feita no common
        except c.ErroInstrucao as e:
            erro(str(e))
        sig_key = c.carregar_chave(self.dir / "sig.key")
        sig_cert = c.carregar_cert(self.dir / "sig.crt")
        enc_cert = c.carregar_cert(self.dir / "enc.crt")
        payload = {"v": 1, "id_admin": self.id, "id_equipamento": equipamento,
                   "instrucao": instrucao, "nonce": secrets.token_hex(16),
                   "emitido_em": c.agora_iso(),
                   "fp_cifra": c.impressao_digital(enc_cert)}
        env = {"payload": payload,
               "assinatura": c.assinar(sig_key, c.DOM_CMD, payload),
               "cert_assinatura": c.cert_para_pem(sig_cert),
               "cert_cifra": c.cert_para_pem(enc_cert)}
        r = self._pedir("POST", "/admin/enviar", {"envelope": env})
        local = c.ler_json(self.registo_local, {})
        local[str(r["id_cmd"])] = {"id_equipamento": equipamento, "instrucao": instrucao,
                                   "cmd_digest": c.digest_cmd(payload)}
        c.escrever_json(self.registo_local, local)
        print(f"Comando {r['id_cmd']} enviado a {equipamento} "
              f"(estado: {r['estado']}, timestamp: {r['timestamp']})")

    # -- listar ---------------------------------------------------------------
    def listar(self):
        r = self._pedir("GET", "/admin/listar")
        if not r["comandos"]:
            print("(sem comandos)")
            return
        print(f"{'id_cmd':<7}{'id_equipamento':<18}{'estado':<11}{'timestamp':<30}instrução")
        for x in r["comandos"]:
            print(f"{x['id_cmd']:<7}{x['id_equipamento']:<18}{x['estado']:<11}"
                  f"{x['timestamp']:<30}{x['instrucao']}")

    # -- resultado ------------------------------------------------------------
    def resultado(self, id_cmd):
        r = self._pedir("GET", f"/admin/resultado/{int(id_cmd)}")
        print(f"id_cmd:         {r['id_cmd']}")
        print(f"id_equipamento: {r['id_equipamento']}")
        print(f"instrução:      {r['instrucao']}")
        print(f"estado:         {r['estado']}")
        if r["estado"] != "executado":
            print("resultado:      (ainda não disponível)")
            return
        # O admin NÃO confia no controlador: confirma que o comando devolvido foi
        # mesmo assinado por si e liga o resultado a esse comando.
        try:
            payload, _, _ = c.verificar_envelope(r["envelope"], self.confianca)
            if payload["id_admin"] != self.id:
                raise c.ErroSeguranca("comando não emitido por este administrador")
            sig_propria = c.carregar_cert(self.dir / "sig.crt")
            if r["envelope"]["cert_assinatura"] != c.cert_para_pem(sig_propria):
                raise c.ErroSeguranca("comando assinado com um certificado que não é o meu")
            digest = c.digest_cmd(payload)
            local = c.ler_json(self.registo_local, {}).get(str(r["id_cmd"]))
            if local is None:
                raise c.ErroSeguranca(
                    "comando inexistente no registo local deste administrador")
            if local.get("cmd_digest") != digest:
                raise c.ErroSeguranca("o comando devolvido não é o que enviei")
            if (local.get("id_equipamento") != payload["id_equipamento"]
                    or local.get("instrucao") != payload["instrucao"]):
                raise c.ErroSeguranca(
                    "os dados do comando não correspondem ao registo local")
            if (payload["id_equipamento"] != r["id_equipamento"]
                    or payload["instrucao"] != r["instrucao"]):
                raise c.ErroSeguranca("metadados incoerentes com o comando assinado")
            interior = c.abrir_resultado(
                r["resultado"], self.confianca, c.carregar_chave(self.dir / "enc.key"),
                {"id_cmd": r["id_cmd"], "id_admin": self.id,
                 "id_equipamento": payload["id_equipamento"], "cmd_digest": digest})
        except c.ErroSeguranca as e:
            erro(f"VERIFICAÇÃO FALHOU - resultado não é de confiança: {e}", 2)
        print("verificação:    OK (assinatura do equipamento, ligação ao comando, "
              "integridade)")
        print(f"executado em:   {interior['executado_em']}")
        print("resultado:")
        print(interior["resultado"])

    # -- cancelar -------------------------------------------------------------
    def cancelar(self, id_cmd):
        r = self._pedir("POST", f"/admin/cancelar/{int(id_cmd)}", {})
        print(f"Comando {r['id_cmd']}: estado {r['estado']}")


def main():
    ap = argparse.ArgumentParser(description="Cliente do administrador",
                                 epilog=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--id", required=True, help="identificador do administrador")
    ap.add_argument("--raiz", default="dados")
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--porta", type=int, default=8443)
    ap.add_argument("acao")
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()
    acao, args = a.acao, a.args
    m = re.fullmatch(r"(resultado|cancelar)_(\d+)", acao)
    if m:
        acao, args = m.group(1), [m.group(2)]
    adm = Admin(a.raiz, a.id, a.host, a.porta)
    if acao == "enviar" and len(args) == 2:
        adm.enviar(*args)
    elif acao == "listar" and not args:
        adm.listar()
    elif acao in ("resultado", "cancelar") and len(args) == 1 and args[0].isdigit():
        getattr(adm, acao)(args[0])
    else:
        ap.error("ação inválida; veja --help")


if __name__ == "__main__":
    main()
