#!/usr/bin/env python3
"""
controlador.py - Servidor (intermediário) entre administradores e equipamentos.

* HTTPS com TLS 1.3 e autenticação mútua: o controlador identifica quem fala
  pelo certificado de cliente (CN = identificador, OU = papel).
* Atende um pedido de cada vez (como permitido no enunciado).
* Guarda os comandos em estado.json. A instrução fica em claro (auditoria) mas
  vem assinada pelo administrador; o resultado fica cifrado para o administrador
  e o controlador NÃO o consegue ler.
* Aplica o ficheiro de permissões (permissoes.json) e o registo (registo.json).
"""
import argparse
import re
import socket
import socketserver
import ssl
import sys
import traceback
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from cryptography import x509

import common as c

MAX_CORPO = 8 * 1024 * 1024
Identidade = namedtuple("Identidade", "id papel")


class ErroHTTP(Exception):
    def __init__(self, estado, msg):
        super().__init__(msg)
        self.estado, self.msg = estado, msg


class Controlador:
    def __init__(self, raiz):
        self.raiz = Path(raiz)
        self.dir = self.raiz / "entidades" / "controlador"
        self.confianca = c.Confianca(self.raiz)
        self.rotas = [
            ("POST", r"/admin/enviar", "admin", self.h_enviar),
            ("GET", r"/admin/listar", "admin", self.h_listar),
            ("GET", r"/admin/resultado/(\d{1,9})", "admin", self.h_resultado),
            ("POST", r"/admin/cancelar/(\d{1,9})", "admin", self.h_cancelar),
            ("POST", r"/equip/obter_pendentes", "equipamento", self.h_pendentes),
            ("POST", r"/equip/reportar/(\d{1,9})", "equipamento", self.h_reportar),
        ]

    # -- estado em ficheiro (relido a cada pedido) -------------------------
    def registo(self):
        return c.ler_json(self.dir / "registo.json", {})

    def permissoes(self):
        return c.ler_json(self.dir / "permissoes.json", {})

    def carregar(self):
        return c.ler_json(self.dir / "estado.json", {"proximo_id": 1, "comandos": {}})

    def guardar(self, estado):
        c.escrever_json(self.dir / "estado.json", estado)

    def auditar(self, texto):
        linha = f"{c.agora_iso()} {texto}"
        print(linha, flush=True)
        with open(self.dir / "auditoria.log", "a", encoding="utf-8") as f:
            f.write(linha + "\n")

    # -- autenticação ------------------------------------------------------
    def identificar(self, der):
        """Valida o certificado TLS do cliente e confirma que está registado."""
        try:
            cert = x509.load_der_x509_certificate(der)
            ident = self.confianca.verificar(cert, ("admin", "equipamento"),
                                             None, "tls")
        except (ValueError, c.ErroSeguranca) as e:
            raise ErroHTTP(403, f"identidade recusada: {e}")
        papel = c.cert_papel(cert)
        if self.registo().get(ident) != papel:
            raise ErroHTTP(403, "entidade não registada")
        return Identidade(ident, papel)

    # -- operações dos administradores ------------------------------------
    def h_enviar(self, ident, corpo):
        env = corpo.get("envelope") if isinstance(corpo, dict) else None
        if not isinstance(env, dict):
            raise ErroHTTP(400, "pedido malformado")
        try:
            payload, _, _ = c.verificar_envelope(env, self.confianca)
        except c.ErroSeguranca as e:
            raise ErroHTTP(400, f"comando rejeitado: {e}")
        if payload["id_admin"] != ident.id:
            raise ErroHTTP(403, "id_admin não corresponde à identidade autenticada")
        equip = payload["id_equipamento"]
        if self.registo().get(equip) != "equipamento":
            raise ErroHTTP(404, "equipamento desconhecido")
        if equip not in self.permissoes().get(ident.id, []):
            self.auditar(f"RECUSADO {ident.id} -> {equip}: sem permissão "
                         f"({payload['instrucao']!r})")
            raise ErroHTTP(403, "sem permissão para gerir este equipamento")
        estado = self.carregar()
        for cmd in estado["comandos"].values():
            if (cmd["id_admin"] == ident.id
                    and cmd["envelope"]["payload"]["nonce"] == payload["nonce"]):
                raise ErroHTTP(409, "nonce já utilizado")
        id_cmd = estado["proximo_id"]
        estado["proximo_id"] = id_cmd + 1
        ts = c.agora_iso()
        estado["comandos"][str(id_cmd)] = {
            "id_cmd": id_cmd, "id_admin": ident.id, "id_equipamento": equip,
            "instrucao": payload["instrucao"], "timestamp": ts,
            "estado": "pendente", "resultado": None, "envelope": env,
            "entregue": False, "entregue_em": None}
        self.guardar(estado)
        self.auditar(f"ENVIAR cmd={id_cmd} {ident.id} -> {equip}: {payload['instrucao']!r}")
        return 200, {"id_cmd": id_cmd, "timestamp": ts, "estado": "pendente"}

    def h_listar(self, ident, corpo):
        estado = self.carregar()
        lista = [{k: cmd[k] for k in ("id_cmd", "id_equipamento", "instrucao",
                                      "timestamp", "estado")}
                 for cmd in estado["comandos"].values() if cmd["id_admin"] == ident.id]
        lista.sort(key=lambda x: x["id_cmd"])
        return 200, {"comandos": lista}

    def _comando_do_admin(self, estado, ident, sid):
        cmd = estado["comandos"].get(sid)
        if cmd is None or cmd["id_admin"] != ident.id:
            # mesma resposta para "não existe" e "é de outro admin": não revela nada
            raise ErroHTTP(404, "comando inexistente")
        return cmd

    def h_resultado(self, ident, corpo, sid):
        cmd = self._comando_do_admin(self.carregar(), ident, sid)
        return 200, {"id_cmd": cmd["id_cmd"], "id_equipamento": cmd["id_equipamento"],
                     "instrucao": cmd["instrucao"], "timestamp": cmd["timestamp"],
                     "estado": cmd["estado"], "resultado": cmd["resultado"],
                     "envelope": cmd["envelope"]}

    def h_cancelar(self, ident, corpo, sid):
        estado = self.carregar()
        cmd = self._comando_do_admin(estado, ident, sid)
        if cmd["estado"] != "pendente":
            raise ErroHTTP(409, f"só é possível cancelar comandos pendentes "
                                f"(estado atual: {cmd['estado']})")
        if cmd.get("entregue", False):
            raise ErroHTTP(409, "o comando já foi disponibilizado ao equipamento; "
                                "não é possível garantir o cancelamento")
        cmd["estado"] = "cancelado"
        self.guardar(estado)
        self.auditar(f"CANCELAR cmd={cmd['id_cmd']} por {ident.id}")
        return 200, {"id_cmd": cmd["id_cmd"], "estado": "cancelado"}

    # -- operações dos equipamentos ---------------------------------------
    def h_pendentes(self, ident, corpo):
        estado = self.carregar()
        lista = []
        alterado = False
        for cmd in estado["comandos"].values():
            if cmd["id_equipamento"] != ident.id or cmd["estado"] != "pendente":
                continue
            # A marca é persistida antes de a resposta sair. Assim, um pedido
            # de cancelamento posterior não pode competir com uma execução já
            # disponibilizada ao equipamento.
            if not cmd.get("entregue", False):
                cmd["entregue"] = True
                cmd["entregue_em"] = c.agora_iso()
                alterado = True
            lista.append({"id_cmd": cmd["id_cmd"], "timestamp": cmd["timestamp"],
                          "envelope": cmd["envelope"]})
        if alterado:
            self.guardar(estado)
        lista.sort(key=lambda x: (x["timestamp"], x["id_cmd"]))
        self.auditar(f"OBTER_PENDENTES {ident.id}: {len(lista)} comando(s)")
        return 200, {"comandos": lista}

    def h_reportar(self, ident, corpo, sid):
        estado = self.carregar()
        cmd = estado["comandos"].get(sid)
        if cmd is None or cmd["id_equipamento"] != ident.id:
            raise ErroHTTP(404, "comando inexistente")
        if cmd["estado"] != "pendente":
            raise ErroHTTP(409, f"comando no estado {cmd['estado']}")
        bundle = corpo.get("bundle") if isinstance(corpo, dict) else None
        try:
            dados = c.verificar_selo(bundle, self.confianca, ident.id)
        except c.ErroSeguranca as e:
            raise ErroHTTP(400, f"resultado rejeitado: {e}")
        esperado = {"id_cmd": cmd["id_cmd"], "id_admin": cmd["id_admin"],
                    "id_equipamento": cmd["id_equipamento"],
                    "cmd_digest": c.digest_cmd(cmd["envelope"]["payload"])}
        for k, v in esperado.items():
            if dados.get(k) != v:
                raise ErroHTTP(400, f"resultado não corresponde ao comando ({k})")
        cmd["resultado"] = bundle
        cmd["estado"] = "executado"
        self.guardar(estado)
        self.auditar(f"REPORTAR cmd={cmd['id_cmd']} por {ident.id} (resultado cifrado)")
        return 200, {"id_cmd": cmd["id_cmd"], "estado": "executado"}


class Manipulador(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    timeout = 15
    controlador = None

    def log_message(self, *args):
        pass

    def _responder(self, estado, obj):
        dados = c.json.dumps(obj).encode("utf-8")
        self.send_response(estado)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def _tratar(self, metodo):
        ctrl = self.controlador
        try:
            ident = ctrl.identificar(self.connection.getpeercert(binary_form=True))
            corpo = None
            if metodo == "POST":
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    raise ErroHTTP(400, "Content-Length inválido")
                if n < 0 or n > MAX_CORPO:
                    raise ErroHTTP(413, "pedido demasiado grande")
                bruto = self.rfile.read(n)
                try:
                    corpo = c.json.loads(bruto) if bruto else {}
                except ValueError:
                    raise ErroHTTP(400, "JSON inválido")
            for m, rx, papel, fn in ctrl.rotas:
                ok = re.fullmatch(rx, self.path)
                if m == metodo and ok:
                    if ident.papel != papel:
                        raise ErroHTTP(403, "operação não disponível para este papel")
                    estado, obj = fn(ident, corpo, *ok.groups())
                    return self._responder(estado, obj)
            raise ErroHTTP(404, "rota desconhecida")
        except ErroHTTP as e:
            self._responder(e.estado, {"erro": e.msg})
        except Exception:                                  # nunca revelar detalhes
            traceback.print_exc()
            self._responder(500, {"erro": "erro interno"})

    def do_GET(self):
        self._tratar("GET")

    def do_POST(self):
        self._tratar("POST")


class Servidor(HTTPServer):
    def __init__(self, endereco, manip, ctx):
        self.ctx = ctx
        super().__init__(endereco, manip)

    def server_bind(self):                    # evita getfqdn() (lento sem DNS)
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def get_request(self):
        sock, addr = self.socket.accept()
        sock.settimeout(10)                   # um cliente lento não bloqueia os outros
        try:
            return self.ctx.wrap_socket(sock, server_side=True), addr
        except (ssl.SSLError, OSError) as e:
            sock.close()
            print(f"[controlador] ligação TLS recusada: {getattr(e, 'reason', e)}",
                  flush=True)
            raise OSError("handshake falhou")

    def handle_error(self, request, client_address):
        print(f"[controlador] erro ao tratar {client_address}: "
              f"{sys.exc_info()[1]}", file=sys.stderr, flush=True)


def main():
    ap = argparse.ArgumentParser(description="Controlador do sistema")
    ap.add_argument("--raiz", default="dados")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--porta", type=int, default=8443)
    a = ap.parse_args()
    raiz = Path(a.raiz)
    ctrl = Controlador(raiz)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED               # sem certificado válido: sem ligação
    ctx.load_verify_locations(cafile=str(raiz / "pki" / "ca.crt"))
    d = raiz / "entidades" / "controlador"
    ctx.load_cert_chain(d / "tls.crt", d / "tls.key", password=c._palavra_passe())
    Manipulador.controlador = ctrl
    httpd = Servidor((a.host, a.porta), Manipulador, ctx)
    print(f"[controlador] a ouvir em https://{a.host}:{a.porta} (TLS 1.3, mTLS)",
          flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[controlador] terminado")


if __name__ == "__main__":
    main()
