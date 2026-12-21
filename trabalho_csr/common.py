"""
common.py - Funções partilhadas por controlador, administradores e equipamentos.

Contém:
  * utilitários de JSON canónico, base64 e escrita atómica de ficheiros;
  * validação da sintaxe das instruções;
  * verificação de certificados (cadeia até à CA, validade, revogação, papel,
    identificador e utilização da chave);
  * assinatura / verificação de comandos (envelope do administrador);
  * cifra híbrida + assinatura dos resultados (envelope do equipamento);
  * cliente HTTPS com TLS 1.3 e autenticação mútua.

Todas as primitivas criptográficas vêm da biblioteca `cryptography`;
nenhum algoritmo é implementado de raiz.
"""
import base64
import hashlib
import http.client
import json
import os
import re
import ssl
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

# --------------------------------------------------------------------------
# Constantes
# --------------------------------------------------------------------------
MAX_INSTR = 100

# Prefixos de separação de domínio: uma assinatura de comando nunca pode ser
# reaproveitada como assinatura de resultado (e vice-versa).
DOM_CMD = b"CSR-TP2/comando/v1\x00"
DOM_RES = b"CSR-TP2/resultado/v1\x00"

RE_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RE_NONCE = re.compile(r"^[0-9a-f]{32}$")
RE_PARAM = re.compile(r"^[A-Za-z0-9_.\-/]{1,32}$")

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),
                    algorithm=hashes.SHA256(), label=None)


class ErroSeguranca(Exception):
    """Falha de verificação criptográfica ou de política de segurança."""


class ErroInstrucao(ValueError):
    """Instrução com sintaxe inválida."""


# --------------------------------------------------------------------------
# Utilitários gerais
# --------------------------------------------------------------------------
def canon(obj) -> bytes:
    """JSON canónico (chaves ordenadas, sem espaços, ASCII): bytes que se assinam."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def b64e(dados: bytes) -> str:
    return base64.b64encode(dados).decode("ascii")


def b64d(texto) -> bytes:
    try:
        return base64.b64decode(texto.encode("ascii"), validate=True)
    except (ValueError, AttributeError, UnicodeEncodeError):
        raise ErroSeguranca("base64 inválido")


def agora_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def ler_json(caminho, por_omissao=None):
    caminho = Path(caminho)
    if not caminho.exists():
        return por_omissao
    with open(caminho, "r", encoding="utf-8") as f:
        return json.load(f)


def escrever_json(caminho, obj):
    """Escrita atómica (ficheiro temporário + rename) para não corromper o estado."""
    caminho = Path(caminho)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=caminho.parent, prefix=caminho.name + ".",
                               suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, caminho)


@contextmanager
def bloqueio_ficheiro(caminho, timeout=60):
    """
    Bloqueio exclusivo entre processos para proteger atualizações do estado local.
    Usa flock em sistemas POSIX e locking do msvcrt no Windows.
    O bloqueio é libertado automaticamente pelo sistema se o processo terminar.
    """
    caminho = Path(caminho)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    bloqueado = False
    with open(caminho, "a+b") as f:
        if os.name == "nt":
            import msvcrt
            f.seek(0, os.SEEK_END)
            if f.tell() == 0:
                f.write(b"\\0")
                f.flush()
            limite = time.monotonic() + timeout
            while not bloqueado:
                f.seek(0)
                try:
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                    bloqueado = True
                except OSError:
                    if time.monotonic() >= limite:
                        raise TimeoutError(f"tempo esgotado ao bloquear {caminho}")
                    time.sleep(0.05)
        else:
            import errno
            import fcntl
            limite = time.monotonic() + timeout
            while not bloqueado:
                try:
                    fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    bloqueado = True
                except OSError as e:
                    if e.errno not in (errno.EACCES, errno.EAGAIN):
                        raise
                    if time.monotonic() >= limite:
                        raise TimeoutError(f"tempo esgotado ao bloquear {caminho}")
                    time.sleep(0.05)
        try:
            yield
        finally:
            if bloqueado:
                if os.name == "nt":
                    import msvcrt
                    f.seek(0)
                    msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(f.fileno(), fcntl.LOCK_UN)


# --------------------------------------------------------------------------
# Instruções
# --------------------------------------------------------------------------
def validar_instrucao(texto):
    """
    Valida a sintaxe (set <param> <valor> | get <param> | show) e devolve
    (operacao, argumentos). Levanta ErroInstrucao se inválida.
    """
    if not isinstance(texto, str) or not texto:
        raise ErroInstrucao("instrução vazia")
    if len(texto) > MAX_INSTR:
        raise ErroInstrucao(f"instrução com mais de {MAX_INSTR} caracteres")
    if not all(0x20 <= ord(ch) <= 0x7E for ch in texto):
        raise ErroInstrucao("a instrução só pode ter ASCII imprimível")
    if texto != texto.strip():
        raise ErroInstrucao("espaços no início ou no fim da instrução")
    partes = texto.split(" ", 2)
    op = partes[0]
    if op == "show" and len(partes) == 1:
        return "show", []
    if op == "get" and len(partes) == 2 and RE_PARAM.match(partes[1]):
        return "get", [partes[1]]
    if (op == "set" and len(partes) == 3 and RE_PARAM.match(partes[1])
            and partes[2] and partes[2] == partes[2].strip()):
        return "set", [partes[1], partes[2]]
    raise ErroInstrucao("sintaxe inválida; use: set <parametro> <valor> | "
                        "get <parametro> | show")


# --------------------------------------------------------------------------
# Chaves e certificados
# --------------------------------------------------------------------------
def _palavra_passe():
    """Palavra-passe opcional que protege as chaves privadas em disco."""
    p = os.environ.get("CSR_PASSPHRASE")
    return p.encode("utf-8") if p else None


def carregar_chave(caminho):
    return serialization.load_pem_private_key(Path(caminho).read_bytes(),
                                              password=_palavra_passe())


def guardar_chave(caminho, chave):
    pw = _palavra_passe()
    enc = (serialization.BestAvailableEncryption(pw) if pw
           else serialization.NoEncryption())
    dados = chave.private_bytes(serialization.Encoding.PEM,
                                serialization.PrivateFormat.PKCS8, enc)
    caminho = Path(caminho)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(caminho, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(dados)


def carregar_cert(caminho):
    return x509.load_pem_x509_certificate(Path(caminho).read_bytes())


def cert_de_pem(texto):
    try:
        return x509.load_pem_x509_certificate(texto.encode("ascii"))
    except (ValueError, AttributeError, UnicodeEncodeError):
        raise ErroSeguranca("certificado malformado")


def cert_para_pem(cert) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def impressao_digital(cert) -> str:
    """SHA-256 do certificado em DER (hex)."""
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _atributo(cert, oid):
    attrs = cert.subject.get_attributes_for_oid(oid)
    return attrs[0].value if len(attrs) == 1 else None


def cert_id(cert):
    return _atributo(cert, NameOID.COMMON_NAME)


def cert_papel(cert):
    return _atributo(cert, NameOID.ORGANIZATIONAL_UNIT_NAME)


class Confianca:
    """
    Decide se um certificado merece confiança. Todas as entidades têm a
    certificado da CA pré-instalado (pki/ca.crt) e consultam a CRL assinada
    pela CA (pki/crl.pem).
    """

    def __init__(self, raiz):
        self.raiz = Path(raiz)
        self.ca = carregar_cert(self.raiz / "pki" / "ca.crt")

    def _crl(self):
        crl = x509.load_pem_x509_crl((self.raiz / "pki" / "crl.pem").read_bytes())
        if not crl.is_signature_valid(self.ca.public_key()):
            raise ErroSeguranca("CRL com assinatura inválida")
        if crl.next_update_utc < datetime.now(timezone.utc):
            raise ErroSeguranca("CRL expirada (falha fechada)")
        return crl

    def verificar(self, cert, papeis, id_esperado=None, uso="assinatura"):
        """
        Verifica: emitido diretamente pela CA, dentro do prazo, não revogado,
        papel (OU), identificador (CN) e utilização da chave (KeyUsage).
        `uso` in {"assinatura", "cifra", "tls"}.
        """
        if isinstance(papeis, str):
            papeis = (papeis,)
        try:
            cert.verify_directly_issued_by(self.ca)
        except (ValueError, TypeError, InvalidSignature):
            raise ErroSeguranca("certificado não emitido pela CA")
        agora = datetime.now(timezone.utc)
        if not (cert.not_valid_before_utc <= agora <= cert.not_valid_after_utc):
            raise ErroSeguranca("certificado fora do prazo de validade")
        try:
            revogado = self._crl().get_revoked_certificate_by_serial_number(
                cert.serial_number)
        except (OSError, ValueError) as e:
            raise ErroSeguranca(f"CRL indisponível: {e}")
        if revogado is not None:
            raise ErroSeguranca("certificado revogado")
        if cert_papel(cert) not in papeis:
            raise ErroSeguranca("papel do certificado inadequado")
        ident = cert_id(cert)
        if ident is None or not RE_ID.match(ident):
            raise ErroSeguranca("identificador inválido no certificado")
        if id_esperado is not None and ident != id_esperado:
            raise ErroSeguranca("o certificado pertence a outra entidade")
        try:
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        except x509.ExtensionNotFound:
            raise ErroSeguranca("certificado sem KeyUsage")
        if uso == "assinatura":
            ok = ku.digital_signature and not ku.key_encipherment
            if not isinstance(cert.public_key(), ed25519.Ed25519PublicKey):
                ok = False
        elif uso == "cifra":
            ok = ku.key_encipherment and not ku.digital_signature
            pk = cert.public_key()
            if not (isinstance(pk, rsa.RSAPublicKey) and pk.key_size >= 3072):
                ok = False
        elif uso == "tls":
            ok = ku.digital_signature
        else:
            ok = False
        if not ok:
            raise ErroSeguranca(f"utilização de chave inadequada ({uso})")
        return ident


# --------------------------------------------------------------------------
# Comandos: assinatura do administrador
# --------------------------------------------------------------------------
CAMPOS_PAYLOAD = {"v", "id_admin", "id_equipamento", "instrucao", "nonce",
                  "emitido_em", "fp_cifra"}


def assinar(chave_ed25519, dominio: bytes, obj) -> str:
    return b64e(chave_ed25519.sign(dominio + canon(obj)))


def verificar_assinatura(cert, dominio: bytes, obj, assinatura_b64):
    pk = cert.public_key()
    if not isinstance(pk, ed25519.Ed25519PublicKey):
        raise ErroSeguranca("algoritmo de assinatura inesperado")
    try:
        pk.verify(b64d(assinatura_b64), dominio + canon(obj))
    except InvalidSignature:
        raise ErroSeguranca("assinatura inválida")


def digest_cmd(payload) -> str:
    """Resumo do comando assinado; liga o resultado ao comando que o originou."""
    return hashlib.sha256(DOM_CMD + canon(payload)).hexdigest()


def verificar_envelope(env, confianca):
    """
    Verifica o envelope de um comando e devolve (payload, cert_assin, cert_cifra).
    Levanta ErroSeguranca se qualquer verificação falhar.
    """
    try:
        payload = env["payload"]
        assinatura = env["assinatura"]
        cs = cert_de_pem(env["cert_assinatura"])
        ce = cert_de_pem(env["cert_cifra"])
    except (KeyError, TypeError):
        raise ErroSeguranca("envelope malformado")
    if not isinstance(payload, dict) or set(payload) != CAMPOS_PAYLOAD:
        raise ErroSeguranca("campos do comando inválidos")
    if payload["v"] != 1:
        raise ErroSeguranca("versão desconhecida")
    for campo in ("id_admin", "id_equipamento"):
        if not isinstance(payload[campo], str) or not RE_ID.match(payload[campo]):
            raise ErroSeguranca(f"{campo} inválido")
    if not isinstance(payload["nonce"], str) or not RE_NONCE.match(payload["nonce"]):
        raise ErroSeguranca("nonce inválido")
    if not isinstance(payload["emitido_em"], str) or len(payload["emitido_em"]) > 40:
        raise ErroSeguranca("emitido_em inválido")
    try:
        validar_instrucao(payload["instrucao"])
    except ErroInstrucao as e:
        raise ErroSeguranca(f"instrução inválida: {e}")
    confianca.verificar(cs, "admin", payload["id_admin"], "assinatura")
    confianca.verificar(ce, "admin", payload["id_admin"], "cifra")
    if payload["fp_cifra"] != impressao_digital(ce):
        raise ErroSeguranca("certificado de cifra não corresponde ao assinado")
    verificar_assinatura(cs, DOM_CMD, payload, assinatura)
    return payload, cs, ce


# --------------------------------------------------------------------------
# Resultados: cifra híbrida (RSA-OAEP + AES-256-GCM) e assinatura do equipamento
# --------------------------------------------------------------------------
def _meta(d):
    return {"v": 1, "id_cmd": d["id_cmd"], "id_admin": d["id_admin"],
            "id_equipamento": d["id_equipamento"], "cmd_digest": d["cmd_digest"]}


def selar_resultado(resultado, info, enc_cert, chave_assin, cert_assin):
    """
    Cifra o resultado para o administrador e assina o conjunto (cifrar-e-assinar).
    `info`: id_cmd, id_admin, id_equipamento, cmd_digest, instrucao.
    """
    pk = enc_cert.public_key()
    if not (isinstance(pk, rsa.RSAPublicKey) and pk.key_size >= 3072):
        raise ErroSeguranca("chave de cifra do administrador inadequada")
    chave = AESGCM.generate_key(bit_length=256)       # chave nova por resultado
    nonce = os.urandom(12)
    meta = _meta(info)
    interior = {"id_cmd": info["id_cmd"], "id_equipamento": info["id_equipamento"],
                "cmd_digest": info["cmd_digest"], "instrucao": info["instrucao"],
                "resultado": resultado, "executado_em": agora_iso()}
    cifra = AESGCM(chave).encrypt(nonce, canon(interior), canon(meta))
    dados = dict(meta,
                 chave_cifrada=b64e(pk.encrypt(chave, OAEP)),
                 nonce=b64e(nonce), cifra=b64e(cifra))
    return {"dados": dados,
            "assinatura": assinar(chave_assin, DOM_RES, dados),
            "cert_assinatura": cert_para_pem(cert_assin)}


def verificar_selo(bundle, confianca, id_equipamento):
    """Verifica cadeia + assinatura do equipamento; devolve `dados`."""
    try:
        dados = bundle["dados"]
        cs = cert_de_pem(bundle["cert_assinatura"])
        assinatura = bundle["assinatura"]
        if set(dados) != {"v", "id_cmd", "id_admin", "id_equipamento", "cmd_digest",
                          "chave_cifrada", "nonce", "cifra"}:
            raise ErroSeguranca("campos do resultado inválidos")
    except (KeyError, TypeError):
        raise ErroSeguranca("resultado malformado")
    confianca.verificar(cs, "equipamento", id_equipamento, "assinatura")
    verificar_assinatura(cs, DOM_RES, dados, assinatura)
    return dados


def abrir_resultado(bundle, confianca, chave_cifra_priv, esperado):
    """
    Lado do administrador: verifica a autenticidade/integridade e decifra.
    `esperado`: id_cmd, id_admin, id_equipamento, cmd_digest (conhecidos do admin).
    """
    dados = verificar_selo(bundle, confianca, esperado["id_equipamento"])
    for campo in ("id_cmd", "id_admin", "id_equipamento", "cmd_digest"):
        if dados[campo] != esperado[campo]:
            raise ErroSeguranca(f"o resultado não corresponde ao comando ({campo})")
    try:
        chave = chave_cifra_priv.decrypt(b64d(dados["chave_cifrada"]), OAEP)
        interior = json.loads(AESGCM(chave).decrypt(
            b64d(dados["nonce"]), b64d(dados["cifra"]), canon(_meta(dados))))
    except (ValueError, InvalidTag):
        raise ErroSeguranca("falha ao decifrar o resultado")
    for campo in ("id_cmd", "id_equipamento", "cmd_digest"):
        if interior.get(campo) != dados[campo]:
            raise ErroSeguranca("conteúdo cifrado incoerente com os metadados")
    return interior


# --------------------------------------------------------------------------
# Cliente HTTPS (TLS 1.3, autenticação mútua)
# --------------------------------------------------------------------------
class Cliente:
    def __init__(self, raiz, id_entidade, host="localhost", porta=8443):
        raiz = Path(raiz)
        self.dir = raiz / "entidades" / id_entidade
        self.host, self.porta = host, porta
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(raiz / "pki" / "ca.crt"))
        ctx.load_cert_chain(self.dir / "tls.crt", self.dir / "tls.key",
                            password=_palavra_passe())
        self.ctx = ctx

    def pedir(self, metodo, caminho, corpo=None):
        conn = http.client.HTTPSConnection(self.host, self.porta,
                                           context=self.ctx, timeout=20)
        try:
            dados = json.dumps(corpo).encode("utf-8") if corpo is not None else None
            conn.request(metodo, caminho, body=dados,
                         headers={"Content-Type": "application/json"})
            r = conn.getresponse()
            bruto = r.read()
            try:
                obj = json.loads(bruto)
            except ValueError:
                obj = {"erro": bruto[:200].decode("utf-8", "replace")}
            return r.status, obj
        finally:
            conn.close()
