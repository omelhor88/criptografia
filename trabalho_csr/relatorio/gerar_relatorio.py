#!/usr/bin/env python3
"""
Gera relatorio.pdf (máx. 10 páginas) com reportlab.

Antes de entregar: preencher GRUPO abaixo (nomes e números dos 3 membros)
e voltar a correr:   python gerar_relatorio.py
"""
from pathlib import Path

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_JUSTIFY
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (KeepTogether, Paragraph, Preformatted,
                                SimpleDocTemplate, Spacer, Table, TableStyle)

# ---------------------------------------------------------------- A PREENCHER
GRUPO = "Grupo __ — [Nome 1 (n.º)], [Nome 2 (n.º)], [Nome 3 (n.º)]"
UC = "Criptografia e Segurança de Redes — Trabalho Prático em Grupo"
# ---------------------------------------------------------------------------

FD = "/usr/share/fonts/truetype/dejavu/"
pdfmetrics.registerFont(TTFont("DV", FD + "DejaVuSans.ttf"))
pdfmetrics.registerFont(TTFont("DV-B", FD + "DejaVuSans-Bold.ttf"))
pdfmetrics.registerFont(TTFont("DV-I", FD + "DejaVuSans-Oblique.ttf"))
pdfmetrics.registerFont(TTFont("DV-BI", FD + "DejaVuSans-BoldOblique.ttf"))
pdfmetrics.registerFont(TTFont("DVM", FD + "DejaVuSansMono.ttf"))
pdfmetrics.registerFontFamily("DV", normal="DV", bold="DV-B", italic="DV-I", boldItalic="DV-BI")

AZUL = colors.HexColor("#1F3A5F")
CINZA = colors.HexColor("#F2F4F7")

corpo = ParagraphStyle("corpo", fontName="DV", fontSize=8.8, leading=11.6,
                       alignment=TA_JUSTIFY, spaceAfter=4)
h1 = ParagraphStyle("h1", fontName="DV-B", fontSize=11.5, leading=14, textColor=AZUL,
                    spaceBefore=8, spaceAfter=4, keepWithNext=1)
h2 = ParagraphStyle("h2", fontName="DV-B", fontSize=9.4, leading=12, textColor=AZUL,
                    spaceBefore=4, spaceAfter=2, keepWithNext=1)
titulo = ParagraphStyle("titulo", fontName="DV-B", fontSize=16, leading=20, textColor=AZUL)
sub = ParagraphStyle("sub", fontName="DV", fontSize=9.5, leading=13, textColor=colors.HexColor("#444444"))
cel = ParagraphStyle("cel", fontName="DV", fontSize=7.4, leading=9.2)
celb = ParagraphStyle("celb", parent=cel, fontName="DV-B", textColor=colors.white)
item = ParagraphStyle("item", parent=corpo, leftIndent=11, bulletIndent=2, spaceAfter=2)
codigo = ParagraphStyle("codigo", fontName="DVM", fontSize=6.9, leading=8.4,
                        backColor=CINZA, borderPadding=4, spaceAfter=6)


def P(t, s=corpo):
    return Paragraph(t, s)


def bl(t):
    return Paragraph(t, item, bulletText="•")


def tabela(linhas, larguras, cabecalho=True):
    dados = [[Paragraph(str(c), celb if (cabecalho and i == 0) else cel) for c in l]
             for i, l in enumerate(linhas)]
    t = Table(dados, colWidths=larguras, repeatRows=1 if cabecalho else 0)
    est = [("VALIGN", (0, 0), (-1, -1), "TOP"),
           ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#B8C0CC")),
           ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
           ("TOPPADDING", (0, 0), (-1, -1), 2.2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2.2)]
    if cabecalho:
        est += [("BACKGROUND", (0, 0), (-1, 0), AZUL)]
        est += [("BACKGROUND", (0, i), (-1, i), CINZA) for i in range(2, len(linhas), 2)]
    t.setStyle(TableStyle(est))
    return t


# ------------------------------------------------------------------ diagrama
def seta(d, x1, y1, x2, y2, texto, dy=4, cor=AZUL):
    d.add(Line(x1, y1, x2, y2, strokeColor=cor, strokeWidth=1.1))
    sg = 1 if x2 > x1 else -1
    d.add(Polygon([x2, y2, x2 - sg * 6, y2 + 3, x2 - sg * 6, y2 - 3], fillColor=cor, strokeColor=cor))
    d.add(String((x1 + x2) / 2, y1 + dy, texto, fontName="DV", fontSize=6.3,
                 textAnchor="middle", fillColor=colors.HexColor("#222222")))


def caixa(d, x, y, w, h, texto, linha2="", cor=AZUL):
    d.add(Rect(x, y, w, h, rx=4, ry=4, fillColor=colors.white, strokeColor=cor, strokeWidth=1.3))
    d.add(String(x + w / 2, y + h - 13, texto, fontName="DV-B", fontSize=8.5,
                 textAnchor="middle", fillColor=cor))
    if linha2:
        for i, l in enumerate(linha2.split("\n")):
            d.add(String(x + w / 2, y + h - 24 - 8 * i, l, fontName="DV", fontSize=6.2,
                         textAnchor="middle", fillColor=colors.HexColor("#333333")))


def diagrama():
    d = Drawing(500, 200)
    laranja = colors.HexColor("#7A4B00")
    caixa(d, 175, 156, 150, 40, "CA (script de setup)", "emite certificados X.509 · publica a CRL", cor=laranja)
    caixa(d, 0, 40, 104, 78, "Administrador", "tls (ECDSA P-256)\nsig (Ed25519)\nenc (RSA-3072)")
    caixa(d, 198, 40, 104, 78, "Controlador", "tls (ECDSA P-256)\nregisto · permissões\ncomandos e resultados\n(resultados CIFRADOS)")
    caixa(d, 396, 40, 104, 78, "Equipamento", "tls (ECDSA P-256)\nsig (Ed25519)\nconfig.json · nonces")
    for (xs, ys, xe) in ((175, 176, 52), (325, 176, 448)):        # CA -> admin / equipamento
        d.add(Line(xs, ys, xe, ys, strokeColor=laranja, strokeDashArray=[2, 2], strokeWidth=0.8))
        d.add(Line(xe, ys, xe, 118, strokeColor=laranja, strokeDashArray=[2, 2], strokeWidth=0.8))
    d.add(Line(250, 156, 250, 118, strokeColor=laranja, strokeDashArray=[2, 2], strokeWidth=0.8))
    d.add(String(250, 138, "certificados", fontName="DV-I", fontSize=6, textAnchor="middle", fillColor=laranja))
    seta(d, 104, 100, 198, 100, "① enviar (assinado)", 4)
    seta(d, 198, 80, 104, 80, "④ resultado cifrado", 4)
    seta(d, 396, 100, 302, 100, "② obter_pendentes", 4)
    seta(d, 302, 80, 396, 80, "② comando assinado", 4)
    seta(d, 396, 58, 302, 58, "③ reportar (cifrado)", 4)
    d.add(Rect(0, 6, 500, 20, rx=3, ry=3, fillColor=CINZA, strokeColor=colors.HexColor("#B8C0CC")))
    d.add(String(250, 13, "Todas as ligações cliente ↔ controlador: TLS 1.3 com autenticação mútua (certificados da CA)",
                 fontName="DV-I", fontSize=6.8, textAnchor="middle"))
    return d


# --------------------------------------------------------------------- texto
def construir(destino):
    doc = SimpleDocTemplate(str(destino), pagesize=A4, leftMargin=1.9 * cm, rightMargin=1.9 * cm,
                            topMargin=1.6 * cm, bottomMargin=1.6 * cm,
                            title="Relatório — Gestão remota e segura de equipamentos de rede",
                            author=GRUPO)
    s = []
    s += [P("Gestão remota e segura de equipamentos de rede", titulo), Spacer(1, 3),
          P(f"{UC}<br/>{GRUPO}", sub), Spacer(1, 6)]

    # ------------------------------------------------------------------ 1
    s += [P("1. Visão geral e pressupostos", h1),
          P("O sistema tem um <b>controlador</b> (servidor) e dois tipos de clientes: <b>administradores</b>, que emitem "
            "comandos <font name='DVM'>set / get / show</font>, e <b>equipamentos</b>, que os executam de forma simulada. "
            "Nunca falam diretamente: o controlador guarda os comandos até o equipamento os pedir e guarda os resultados até "
            "o administrador os consultar. Implementámos tudo em Python 3 com a biblioteca <font name='DVM'>cryptography</font> "
            "(e o módulo <font name='DVM'>ssl</font>/OpenSSL para o TLS); não implementámos nenhum algoritmo de raiz. "
            "O armazenamento é feito em ficheiros JSON e a comunicação por HTTPS com mensagens JSON."),
          diagrama(), Spacer(1, 2),
          P("<b>Modelo de ameaças.</b> O atacante pode escutar e alterar a rede e pode ser um administrador ou equipamento "
            "registado a tentar exceder os seus direitos. O <b>controlador é considerado “honesto mas curioso” para a "
            "confidencialidade dos resultados</b> (não os consegue ler) e <b>potencialmente malicioso para a autenticidade</b> "
            "(não consegue forjar, alterar, redirecionar nem fazer repetir comandos, nem forjar resultados). O que um controlador "
            "malicioso ainda consegue — recusar serviço, atrasar, ver instruções e metadados — está discutido na secção 7. "
            "Pressupomos que a CA é de confiança, que as chaves privadas ficam em segredo em cada entidade e que os relógios "
            "locais são razoáveis (só são usados para prazos de certificados).")]

    # ------------------------------------------------------------------ 2
    s += [P("2. Chaves: geração, distribuição e confirmação de pertença", h1),
          P("<b>Autoridade de certificação.</b> O script <font name='DVM'>setup_pki.py</font> cria uma CA própria "
            "(ECDSA P-256, SHA-256, <i>pathLen</i>=0, KeyUsage <i>keyCertSign/cRLSign</i>) e, para cada entidade, os pares de "
            "chaves e certificados X.509 de que precisa. O certificado da CA é <b>pré-instalado</b> em todas as entidades "
            "(ponto de ancoragem de confiança). Em produção a chave da CA estaria offline e cada entidade geraria o seu par e "
            "enviaria apenas um pedido de certificação; no protótipo o script gera tudo por conveniência e escreve cada chave "
            "privada apenas na pasta da sua entidade (permissões 0600, com cifra opcional por palavra-passe via "
            "<font name='DVM'>CSR_PASSPHRASE</font>). O registo das entidades e o ficheiro de permissões são criados no mesmo passo."),
          P("<b>Separação de chaves por utilização</b> (uma chave, um propósito; o KeyUsage de cada certificado é verificado "
            "no código para impedir confusão entre usos):")]
    s += [tabela([
        ["Chave", "Quem tem", "Algoritmo / tamanho", "Para quê"],
        ["tls", "todos (controlador como servidor)", "ECDSA P-256 + SHA-256; EKU clientAuth / serverAuth",
         "Autenticação mútua no TLS 1.3"],
        ["sig", "administradores e equipamentos", "Ed25519 (assinatura determinística, chave de 256 bits)",
         "Assinar comandos (admin) e resultados (equipamento)"],
        ["enc", "só administradores", "RSA-3072 (e = 65537), OAEP com SHA-256 e MGF1-SHA-256",
         "Receber a chave de sessão dos resultados"],
    ], [1.3 * cm, 4.0 * cm, 6.6 * cm, 5.4 * cm]), Spacer(1, 4)]
    s += [P("<b>Confirmação de que uma chave pertence a quem diz.</b> Cada certificado tem <i>CN</i> = identificador "
            "(p. ex. <font name='DVM'>admin1</font>) e <i>OU</i> = papel (<font name='DVM'>admin</font>, "
            "<font name='DVM'>equipamento</font>, <font name='DVM'>controlador</font>). Antes de confiar numa chave, cada "
            "entidade verifica: (1) emitido <i>diretamente</i> pela CA (assinatura); (2) dentro do prazo; (3) <b>não revogado</b> "
            "na CRL assinada pela CA (se a CRL for inválida ou expirar, a verificação falha: “falha fechada”); (4) papel (OU) "
            "esperado; (5) CN igual ao identificador esperado; (6) KeyUsage/tipo de chave adequados. Assim, o equipamento só "
            "aceita uma chave de assinatura como sendo do <i>admin1</i> se for um certificado da CA com CN=admin1 e OU=admin; o "
            "administrador só aceita um resultado se o certificado de assinatura for da CA com CN igual ao equipamento a que "
            "enviou o comando. Os certificados viajam <i>dentro</i> das mensagens (envelope do comando e do resultado), por isso "
            "o controlador pode transportá-los mas não substituí-los por outros: não os consegue forjar sem a chave da CA. "
            "A revogação (<font name='DVM'>setup_pki.py revogar</font>) atualiza a CRL e produz efeito imediato.")]

    # ------------------------------------------------------------------ 3
    s += [P("3. Protocolo", h1),
          P("3.1 Canal cliente ↔ controlador", h2),
          P("HTTPS com <b>TLS 1.3</b> como versão mínima e <b>autenticação mútua</b>: o controlador exige certificado de cliente "
            "emitido pela CA (<font name='DVM'>CERT_REQUIRED</font>) e os clientes verificam o certificado do servidor (CA e "
            "nome). Dá confidencialidade e integridade (cifras AEAD do TLS 1.3) e autenticação das duas partes. A identidade "
            "usada pelo controlador (<i>id</i> e papel) vem sempre do certificado TLS, nunca de um campo da mensagem. Depois do "
            "handshake o controlador confirma ainda que a entidade consta de <font name='DVM'>registo.json</font> e que o "
            "certificado não foi revogado. Cada rota está restringida a um papel (as de administrador não servem equipamentos "
            "e vice-versa). Os clientes lentos têm <i>timeout</i> para não bloquear o atendimento sequencial."),
          P("3.2 Comando: autenticidade, integridade e execução única", h2),
          P("O administrador constrói o <i>payload</i> e assina-o com a chave <font name='DVM'>sig</font>. A assinatura é feita "
            "sobre JSON canónico (chaves ordenadas, sem espaços) precedido de um prefixo de <b>separação de domínio</b> "
            "(<font name='DVM'>CSR-TP2/comando/v1</font>), para que uma assinatura de comando nunca possa ser reutilizada como "
            "assinatura de resultado."),
          Preformatted(
              "payload  = { v:1, id_admin, id_equipamento, instrucao, nonce (128 bits aleatórios),\n"
              "             emitido_em, fp_cifra = SHA-256(certificado enc do admin) }\n"
              "envelope = { payload, assinatura = Ed25519(DOM_CMD || canon(payload)),\n"
              "             cert_assinatura, cert_cifra }            # certificados do admin (PEM)",
              codigo),
          P("O <b>id_equipamento</b> está dentro do que se assina, por isso o controlador não pode redirecionar o comando para "
            "outro equipamento. O <b>nonce</b> e o <b>fp_cifra</b> também são assinados (o segundo fixa o certificado de cifra "
            "para o qual o resultado tem de ser cifrado). Os campos <i>id_cmd</i>, <i>timestamp</i> e <i>estado</i> são "
            "metadados do controlador e <b>não</b> são assinados (o enunciado define-os como do controlador); por isso o "
            "anti-repetição assenta no nonce e não no id_cmd."),
          P("O controlador, ao receber, verifica a identidade TLS (id_admin tem de coincidir), as permissões, o envelope inteiro "
            "(defesa em profundidade) e que o nonce não foi usado por esse administrador. O <b>equipamento</b>, ao fazer "
            "<font name='DVM'>obter_pendentes</font>, verifica cada comando <i>antes de executar</i>: cadeia de certificados, "
            "CRL, assinatura, destinatário (é ele?), sintaxe da instrução. Depois executa pela ordem do timestamp (desempate pelo "
            "id_cmd)."),
          P("<b>Execução única.</b> O equipamento guarda em disco o par (id_admin, nonce) de cada comando e regista-o "
            "<b>antes</b> de o executar. Uma cópia válida reenviada — pelo atacante ou pelo próprio controlador, com o mesmo ou "
            "com outro id_cmd — é reconhecida e ignorada. O resultado fica guardado localmente até ser reportado (reenviar o "
            "reporte é seguro)."),
          P("3.3 Resultado: confidencialidade perante o controlador, autenticidade e integridade", h2),
          Preformatted(
              "k      = chave AES-256 aleatória (nova por resultado);  n = nonce GCM de 96 bits\n"
              "meta   = { v, id_cmd, id_admin, id_equipamento, cmd_digest = SHA-256(DOM_CMD||canon(payload)) }\n"
              "cifra  = AES-256-GCM_k(n, canon({ id_cmd, id_equipamento, cmd_digest, instrucao,\n"
              "                                 resultado, executado_em }), AAD = canon(meta))\n"
              "dados  = meta + { chave_cifrada = RSA-OAEP(enc_admin, k), nonce = n, cifra }\n"
              "bundle = { dados, assinatura = Ed25519(DOM_RES || canon(dados)), cert_assinatura }",
              codigo),
          P("É cifra híbrida seguida de assinatura (<i>encrypt-then-sign</i>). Só o administrador, com a chave privada "
            "<font name='DVM'>enc</font>, abre a chave de sessão; o controlador guarda o <i>bundle</i> mas não o consegue ler. "
            "O controlador verifica a assinatura (com o certificado do equipamento, validado contra a CA) e que o resultado se refere mesmo ao "
            "comando em causa (recalcula o cmd_digest), rejeitando lixo. Como a assinatura cobre o texto cifrado, o conteúdo "
            "cifrado repete os identificadores e o cmd_digest (e o AAD do GCM liga-os): mesmo que alguém retirasse a assinatura "
            "e a substituísse, o administrador detetaria um resultado que não corresponde ao seu comando."),
          P("Ao consultar com <font name='DVM'>resultado_&lt;id_cmd&gt;</font>, o administrador <b>não confia no controlador</b>: "
            "(1) verifica que o comando devolvido foi assinado por si (e compara o cmd_digest com o que guardou localmente ao "
            "enviar); (2) verifica o certificado do equipamento (CA, CRL, CN = equipamento do comando) e a assinatura do "
            "resultado; (3) confirma que id_cmd, id_admin, id_equipamento e cmd_digest do resultado são os do seu comando; "
            "(4) decifra e confirma a coerência interior/exterior. Qualquer falha termina com erro e sem mostrar o resultado.")]

    # ------------------------------------------------------------------ 4
    s += [P("4. Tabela: requisito de segurança → mecanismo", h1)]
    linhas = [
        ["Requisito de segurança", "Mecanismo escolhido", "Algoritmo / modo / tamanho de chave", "Biblioteca / onde"],
        ["Só entidades registadas interagem; autenticação antes de qualquer operação",
         "Certificados X.509 emitidos pela CA; TLS mútuo; registo.json; CRL",
         "ECDSA P-256 + SHA-256 (certificados TLS); TLS 1.3 (mínimo)",
         "ssl (OpenSSL); cryptography.x509 — controlador.py, common.Confianca"],
        ["Isolamento: um admin não vê comandos/resultados de outro nem envia a equipamentos fora das permissões; um equipamento não obtém comandos de outro",
         "Identidade lida do certificado TLS; permissoes.json; filtros por id_admin / id_equipamento; resposta 404 igual para “não existe” e “não é seu”",
         "—  (política no controlador; o equipamento também confirma que é o destinatário assinado)",
         "controlador.py (h_*); equipamento.verificar_comando"],
        ["Confidencialidade e integridade cliente ↔ controlador",
         "Canal TLS 1.3 com cifras AEAD, autenticação mútua",
         "TLS 1.3 (suites AEAD negociadas pelo OpenSSL, p. ex. AES-GCM / ChaCha20-Poly1305)",
         "ssl (módulo da biblioteca padrão)"],
        ["Autenticidade e integridade da instrução (não forjada nem alterada pelo controlador; instrução legível pelo controlador)",
         "Assinatura digital do administrador sobre o comando (inclui id_equipamento, nonce, fp_cifra); instrução em claro; separação de domínio; cadeia de certificados verificada pelo equipamento",
         "Ed25519 (256 bits) sobre JSON canónico; prefixo CSR-TP2/comando/v1",
         "cryptography.hazmat…ed25519 — common.verificar_envelope"],
        ["Um comando não é executado mais do que uma vez (mesmo reenviado)",
         "Nonce aleatório assinado; conjunto persistente de (id_admin, nonce) no equipamento, registado antes da execução; o controlador também recusa nonces repetidos",
         "Nonce de 128 bits (os.urandom / secrets); sem relógios sincronizados",
         "secrets; equipamento.py (estado.json)"],
        ["Resultado confidencial perante o controlador (só o admin que emitiu o comando o lê)",
         "Cifra híbrida: chave AES fresca por resultado, encapsulada com a chave pública de cifra do admin (fixada no comando assinado por fp_cifra)",
         "AES-256-GCM (nonce 96 bits, AAD = metadados) + RSA-3072 OAEP (SHA-256, MGF1-SHA-256)",
         "cryptography…ciphers.aead.AESGCM; rsa.OAEP — common.selar_resultado"],
        ["O admin verifica origem e integridade do resultado (do equipamento certo, não alterado, do comando certo)",
         "Assinatura do equipamento sobre todo o bundle; ligação ao comando por cmd_digest e AAD; certificado do equipamento validado (CA, CRL, CN)",
         "Ed25519; SHA-256 (cmd_digest); prefixo CSR-TP2/resultado/v1",
         "cryptography; hashlib — common.abrir_resultado"],
        ["Geração e distribuição das chaves; confirmação de que uma chave pertence a quem diz",
         "CA própria (setup); CA pré-instalada; certificados com CN/OU; chaves separadas por utilização (KeyUsage verificado); CRL assinada com falha fechada; chaves privadas 0600 (cifra opcional)",
         "CA ECDSA P-256; entidades: ECDSA P-256 (tls), Ed25519 (sig), RSA-3072 (enc); validade 1 ano (CA 5 anos)",
         "cryptography.x509; setup_pki.py"],
        ["Proibido implementar criptografia de raiz",
         "Apenas primitivas de bibliotecas conhecidas", "—", "cryptography ≥ 42; OpenSSL via ssl"],
    ]
    s += [tabela(linhas, [4.0 * cm, 5.3 * cm, 4.2 * cm, 3.8 * cm]), Spacer(1, 3)]

    # ------------------------------------------------------------------ 5
    s += [P("5. Justificação das principais escolhas", h1),
          bl("<b>TLS 1.3 em vez de protocolo próprio:</b> a confidencialidade/integridade do canal e a autenticação mútua "
             "ficam a cargo de um protocolo muito analisado; o esforço próprio concentra-se onde o TLS <i>não</i> chega: "
             "<b>segurança de ponta a ponta através de um intermediário</b> (admin ↔ equipamento), que o canal, só por si, "
             "não dá."),
          bl("<b>Ed25519 para assinar:</b> assinaturas determinísticas (sem risco de nonce mau), chaves e assinaturas "
             "pequenas, verificação rápida e API difícil de usar mal. <b>RSA-3072 OAEP</b> só para encapsular a chave de sessão "
             "(3072 bits ≈ 128 bits de segurança); em alternativa poder-se-ia usar ECIES (X25519), mas o RSA-OAEP é direto "
             "de explicar e validar com os certificados X.509."),
          bl("<b>AES-256-GCM</b> (AEAD): confidencialidade e integridade do resultado num só passo, com o AAD a ligar o "
             "resultado ao comando. A chave AES é nova por mensagem, por isso o nonce de 96 bits aleatório nunca se repete com "
             "a mesma chave."),
          bl("<b>Nonce em vez de timestamp para evitar repetições:</b> o timestamp é do controlador e não está assinado; o "
             "nonce assinado pelo administrador funciona sem sincronização de relógios e ‘vale’ para qualquer reentrega, venha "
             "de um atacante ou do controlador."),
          bl("<b>Separação de domínio e de chaves:</b> prefixos distintos para comandos e resultados e três chaves com "
             "usos diferentes (e KeyUsage verificado) evitam ataques de reutilização entre protocolos."),
          bl("<b>Validação em profundidade:</b> a sintaxe da instrução (≤ 100 caracteres, ASCII, set/get/show) é validada no "
             "administrador, no controlador e no equipamento; o equipamento nunca confia em nada que o controlador diga.")]

    # ------------------------------------------------------------------ 6
    s += [P("6. Testes e ataques simulados", h1),
          P("<font name='DVM'>testes.py</font> cria uma instalação temporária, arranca o controlador e executa "
            "<b>56 verificações</b> (todas passam). Os ataques de “controlador malicioso” são feitos editando diretamente o "
            "ficheiro de estado do controlador, que é relido a cada pedido.")]
    s += [tabela([
        ["Cenário", "Resultado observado"],
        ["Fluxo completo (set/get/show, ordem por timestamp, reporte, consulta)", "Executado; resultados decifrados e verificados"],
        ["admin1 envia para um equipamento fora das permissões", "Recusado pelo controlador (403)"],
        ["admin2 consulta/cancela comandos de admin1; equipamento pede/reporta comandos de outro", "404 / sem dados; nada é entregue"],
        ["admin2 assina um comando com id_admin=admin1", "Rejeitado (o certificado de assinatura pertence a outra entidade)"],
        ["Cliente sem certificado; certificado de outra CA; servidor com certificado de outra CA; entidade não registada",
         "Ligação recusada (TLS) ou 403"],
        ["Controlador altera a instrução; redireciona para outro equipamento; forja com certificado próprio; troca o "
         "certificado por um de equipamento", "Equipamento rejeita sem executar (assinatura inválida / destinatário / não emitido pela CA / papel)"],
        ["Reentrega do mesmo comando; cópia com novo id_cmd; mesmo envelope reenviado ao controlador",
         "Não executa duas vezes; o controlador recusa o nonce repetido (409)"],
        ["Controlador adultera o texto cifrado; troca resultados entre comandos; usa resultado assinado por outro equipamento; "
         "devolve outro comando ao admin", "O administrador deteta e recusa mostrar o resultado"],
        ["Inspeção do estado do controlador", "Nenhum resultado em claro; chave de sessão só abre com a chave privada do admin"],
        ["Cancelar pendente / já cancelado / já executado", "Só funciona nos pendentes; cancelado não é entregue"],
        ["Instruções inválidas (> 100 caracteres, sintaxe, caracteres de controlo)", "Recusadas na origem"],
        ["Revogação de um admin (todos os certificados) e de uma chave de assinatura", "Controlador recusa o admin; equipamento recusa comandos já assinados com a chave revogada"],
    ], [8.8 * cm, 8.5 * cm]), Spacer(1, 3)]

    # ------------------------------------------------------------------ 7
    s += [P("7. Limitações e riscos residuais", h1),
          bl("<b>Chave privada de um administrador comprometida (sig):</b> o atacante emite comandos válidos para todos os "
             "equipamentos desse administrador até a revogação ser aplicada (CRL). Comandos já assinados continuam válidos "
             "para um equipamento que ainda não os tenha obtido e que consulte uma CRL antiga. Mitigações: revogação imediata, "
             "certificados de curta duração, chaves protegidas por palavra-passe/HSM. Se for a chave <i>enc</i>, todos os "
             "resultados já guardados no controlador podem ser decifrados por quem os tenha (<b>sem sigilo futuro/forward secrecy</b> "
             "nos resultados); mitigar com rotação de chaves."),
          bl("<b>Chave privada de um equipamento (sig) comprometida:</b> o atacante pode enviar resultados falsos como se "
             "fosse esse equipamento (e só esse), mas não ler os resultados de outros."),
          bl("<b>Chave da CA comprometida:</b> perde-se toda a garantia de identidade; a CA é um ponto único de confiança e a "
             "sua chave tem de ficar offline."),
          bl("<b>Controlador malicioso:</b> não forja nem lê, mas pode <i>recusar serviço</i> (descartar, atrasar, não entregar "
             "cancelamentos), ver instruções e metadados (quem, para quem, quando, tamanho) e <b>manipular a ordem</b> de execução, "
             "porque o timestamp e o id_cmd não são assinados. Também pode devolver o estado ‘cancelado’/‘pendente’ errado ao "
             "administrador."),
          bl("<b>Permissões só no controlador:</b> o equipamento não sabe que administradores podem geri-lo; aceita qualquer "
             "administrador com certificado válido que o controlador lhe entregue (o administrador teria de ter assinado o "
             "comando). Melhoria: lista de permissões assinada pela CA e distribuída aos equipamentos."),
          bl("<b>Cancelamento não é garantido</b> se o equipamento já obteve o comando: pode executá-lo e o reporte ser recusado "
             "porque o controlador já o marcou como ‘cancelado’."),
          bl("<b>Execução “no máximo uma vez”:</b> como o nonce é registado antes da execução, uma falha entre o registo e a "
             "execução perde o comando (privilegiámos a garantia pedida no enunciado). O conjunto de nonces cresce "
             "indefinidamente (poderia limitar-se com uma janela temporal assinada)."),
          bl("<b>Disponibilidade:</b> controlador sequencial (permitido) com <i>timeouts</i>, mas vulnerável a negação de "
             "serviço por clientes registados ou por inundação."),
          bl("<b>Protótipo:</b> as chaves são geradas por um só script e a CRL é partilhada por ficheiro (as entidades "
             "correm na mesma máquina); em produção a CRL seria distribuída com validade curta e as chaves nasceriam em cada "
             "entidade. Prazos de certificados dependem do relógio local.")]

    # ------------------------------------------------------------------ 8
    s += [P("8. Conclusão", h1),
          P("Os requisitos do enunciado ficam cobertos por uma combinação de <b>PKI própria</b> (identidade e distribuição de "
            "chaves), <b>TLS 1.3 mútuo</b> (canal), <b>assinaturas Ed25519</b> (autenticidade ponta-a-ponta dos comandos e dos "
            "resultados), <b>nonce persistente</b> (execução única) e <b>cifra híbrida AES-GCM + RSA-OAEP</b> (confidencialidade "
            "dos resultados perante o controlador). A demonstração (README) e a bateria de testes mostram o funcionamento e o "
            "comportamento perante os ataques considerados.")]

    doc.build(s)


if __name__ == "__main__":
    destino = Path(__file__).resolve().parent.parent / "relatorio.pdf"
    construir(destino)
    print("gerado:", destino)
