#!/usr/bin/env python3
"""
equipamento.py - Cliente do equipamento (linha de comandos).

Funções:
  obter_pendentes        pede os comandos pendentes, VERIFICA cada um e executa-os
                         (simulação) pela ordem do timestamp; guarda os resultados
  reportar_<id_cmd>      envia ao controlador o resultado (cifrado) de um comando
  sincronizar            obter_pendentes + reportar de tudo o que falta
  ciclo [segundos]       repete sincronizar periodicamente (modo "daemon")

Exemplos:
  python equipamento.py --id router-braga obter_pendentes
  python equipamento.py --id router-braga reportar_1
  python equipamento.py --id router-braga sincronizar
"""
import argparse
import re
import sys
import time
from pathlib import Path

import common as c


def log(msg):
    print(msg, flush=True)


class Equipamento:
    def __init__(self, raiz, ident, host, porta):
        self.id = ident
        self.raiz = Path(raiz)
        self.dir = self.raiz / "entidades" / ident
        if not (self.dir / "sig.key").exists():
            sys.exit(f"ERRO: equipamento desconhecido: {ident}")
        self.confianca = c.Confianca(self.raiz)
        self.cli = c.Cliente(self.raiz, ident, host, porta)
        self.f_config = self.dir / "config.json"
        self.f_estado = self.dir / "estado.json"

    # -- estado local persistente (nonces já executados + resultados) ---------
    def _estado(self):
        return c.ler_json(self.f_estado, {"executados": {}})

    def _config(self):
        return c.ler_json(self.f_config, {})

    # -- execução simulada ----------------------------------------------------
    def executar(self, instrucao):
        try:
            op, args = c.validar_instrucao(instrucao)
        except c.ErroInstrucao as e:
            return f"ERRO: {e}"
        cfg = self._config()
        if op == "set":
            cfg[args[0]] = args[1]
            c.escrever_json(self.f_config, cfg)
            return "OK"
        if op == "get":
            return cfg.get(args[0], f"ERRO: parâmetro '{args[0]}' inexistente")
        return c.json.dumps(cfg, indent=2, sort_keys=True, ensure_ascii=False)

    # -- obter_pendentes ------------------------------------------------------
    def verificar_comando(self, item):
        """Devolve (payload, cert_cifra). Levanta ErroSeguranca se não for de confiança."""
        payload, _, ce = c.verificar_envelope(item["envelope"], self.confianca)
        if payload["id_equipamento"] != self.id:
            raise c.ErroSeguranca("comando destinado a outro equipamento")
        return payload, ce

    def obter_pendentes(self):
        with c.bloqueio_ficheiro(self.dir / ".estado.lock"):
            return self._obter_pendentes_bloqueado()

    def _obter_pendentes_bloqueado(self):
            try:
                estado_http, resp = self.cli.pedir("POST", "/equip/obter_pendentes", {})
            except OSError as e:
                sys.exit(f"ERRO: não foi possível comunicar com o controlador: {e}")
            if estado_http != 200:
                sys.exit(f"ERRO: o controlador recusou o pedido ({estado_http}): "
                         f"{resp.get('erro')}")
            itens = resp["comandos"]
            try:                      # execução pela ordem do timestamp (desempate: id_cmd)
                itens.sort(key=lambda i: (str(i["timestamp"]), int(i["id_cmd"])))
            except (KeyError, TypeError, ValueError):
                sys.exit("ERRO: resposta malformada do controlador")
            log(f"{len(itens)} comando(s) pendente(s) recebido(s)")
            for item in itens:
                try:
                    id_cmd = int(item["id_cmd"])
                    payload, ce = self.verificar_comando(item)
                except (c.ErroSeguranca, KeyError, TypeError, ValueError) as e:
                    log(f"  [REJEITADO] cmd {item.get('id_cmd')}: {e}")
                    continue
                chave = f"{payload['id_admin']}:{payload['nonce']}"
                estado = self._estado()
                visto = estado["executados"].get(chave)
                if visto is not None:
                    if visto["id_cmd"] != id_cmd:
                        log(f"  [REPETIÇÃO IGNORADA] cmd {id_cmd}: cópia de um comando "
                            f"já executado (cmd {visto['id_cmd']})")
                    else:
                        log(f"  [JÁ EXECUTADO] cmd {id_cmd}: não é executado outra vez")
                    continue
                # Marca como executado ANTES de executar (no máximo uma execução,
                # mesmo que o processo falhe a meio).
                estado["executados"][chave] = {
                    "id_cmd": id_cmd, "id_admin": payload["id_admin"],
                    "instrucao": payload["instrucao"], "cmd_digest": c.digest_cmd(payload),
                    "cert_cifra": c.cert_para_pem(ce), "resultado": None,
                    "reportado": False}
                c.escrever_json(self.f_estado, estado)
                resultado = self.executar(payload["instrucao"])
                estado["executados"][chave]["resultado"] = resultado
                c.escrever_json(self.f_estado, estado)
                log(f"  [EXECUTADO] cmd {id_cmd} de {payload['id_admin']}: "
                    f"{payload['instrucao']!r}")

        # -- reportar -------------------------------------------------------------
    def reportar(self, id_cmd):
        with c.bloqueio_ficheiro(self.dir / ".estado.lock"):
            return self._reportar_bloqueado(id_cmd)

    def _reportar_bloqueado(self, id_cmd):
            estado = self._estado()
            reg = next((r for r in estado["executados"].values()
                        if r["id_cmd"] == int(id_cmd) and r["resultado"] is not None), None)
            if reg is None:
                log(f"  cmd {id_cmd}: não há resultado local para reportar")
                return False
            bundle = c.selar_resultado(
                reg["resultado"],
                {"id_cmd": reg["id_cmd"], "id_admin": reg["id_admin"],
                 "id_equipamento": self.id, "cmd_digest": reg["cmd_digest"],
                 "instrucao": reg["instrucao"]},
                c.cert_de_pem(reg["cert_cifra"]),
                c.carregar_chave(self.dir / "sig.key"),
                c.carregar_cert(self.dir / "sig.crt"))
            try:
                est, resp = self.cli.pedir("POST", f"/equip/reportar/{int(id_cmd)}",
                                           {"bundle": bundle})
            except OSError as e:
                sys.exit(f"ERRO: não foi possível comunicar com o controlador: {e}")
            if est == 200 or (est == 409 and "executado" in str(resp.get("erro"))):
                reg["reportado"] = True
                c.escrever_json(self.f_estado, estado)
                log(f"  [REPORTADO] cmd {id_cmd}")
                return True
            log(f"  [FALHOU] cmd {id_cmd}: {est} {resp.get('erro')}")
            return False
    def sincronizar(self):
        self.obter_pendentes()
        for r in sorted(self._estado()["executados"].values(), key=lambda x: x["id_cmd"]):
            if r["resultado"] is not None and not r["reportado"]:
                self.reportar(r["id_cmd"])


def main():
    ap = argparse.ArgumentParser(description="Cliente do equipamento",
                                 epilog=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--id", required=True, help="identificador do equipamento")
    ap.add_argument("--raiz", default="dados")
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--porta", type=int, default=8443)
    ap.add_argument("acao")
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()
    acao, args = a.acao, a.args
    m = re.fullmatch(r"reportar_(\d+)", acao)
    if m:
        acao, args = "reportar", [m.group(1)]
    eq = Equipamento(a.raiz, a.id, a.host, a.porta)
    if acao == "obter_pendentes" and not args:
        eq.obter_pendentes()
    elif acao == "reportar" and len(args) == 1 and args[0].isdigit():
        eq.reportar(args[0])
    elif acao == "sincronizar" and not args:
        eq.sincronizar()
    elif acao == "ciclo" and len(args) <= 1:
        intervalo = float(args[0]) if args else 5.0
        try:
            while True:
                eq.sincronizar()
                time.sleep(intervalo)
        except KeyboardInterrupt:
            pass
    else:
        ap.error("ação inválida; veja --help")


if __name__ == "__main__":
    main()
