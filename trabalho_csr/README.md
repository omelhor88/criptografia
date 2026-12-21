# Gestão remota e segura de equipamentos de rede

Sistema assíncrono com um **controlador** (servidor) e dois tipos de clientes:
**administradores** (emitem comandos) e **equipamentos** (executam-nos).
Administradores e equipamentos nunca comunicam diretamente.

- Linguagem: Python 3.10 ou superior (testado em 3.13)
- Única dependência: `cryptography` (versão 42 ou superior) — `pip install -r requirements.txt`
- Comunicação: HTTPS (TLS 1.3, autenticação mútua) com mensagens JSON
- Armazenamento: ficheiros JSON

## Ficheiros

| Ficheiro | Função |
|---|---|
| `setup_pki.py` | Script de configuração: cria a CA, os certificados e chaves de todas as entidades, o registo, as permissões, a CRL e a configuração inicial dos equipamentos. Também revoga certificados. |
| `controlador.py` | Servidor intermediário. |
| `admin.py` | Cliente do administrador: `enviar`, `listar`, `resultado_<id_cmd>`, `cancelar_<id_cmd>`. |
| `equipamento.py` | Cliente do equipamento: `obter_pendentes`, `reportar_<id_cmd>` (+ `sincronizar`, `ciclo`). |
| `common.py` | Criptografia, verificação de certificados, validação de instruções, cliente TLS. |
| `testes.py` | Testes incluindo ataques (59 verificações). |

## Execução rápida (demonstração)

Todos os comandos correm a partir desta pasta. Usar vários terminais.

```bash
# 0) (uma vez) criar identidades, chaves e certificados em ./dados
python setup_pki.py iniciar

# 1) terminal A — controlador (fica a correr; Ctrl+C para terminar)
python controlador.py

# 2) terminal B — administrador admin1 envia comandos            ## enunciado tabela 1
python admin.py --id admin1 enviar router-braga "set vlan 20"   
python admin.py --id admin1 enviar router-braga "get vlan"
python admin.py --id admin1 enviar router-braga "show"
python admin.py --id admin1 listar

# 3) terminal C — o equipamento obtém, verifica e executa; depois reporta
python equipamento.py --id router-braga obter_pendentes
python equipamento.py --id router-braga reportar_1
python equipamento.py --id router-braga reportar_2
python equipamento.py --id router-braga reportar_3
#   (ou, tudo de uma vez:  python equipamento.py --id router-braga sincronizar)

# 4) administrador consulta (verifica e decifra) o resultado
python admin.py --id admin1 resultado_2
python admin.py --id admin1 resultado_3

# 5) cancelar um comando ainda pendente
python admin.py --id admin1 enviar switch-porto "set mtu 9000"
python admin.py --id admin1 cancelar_4
```

Também se aceita a forma com espaço: `resultado 2`, `cancelar 4`, `reportar 1`.

### Identidades e permissões de demonstração

| Administrador | Pode gerir |
|---|---|
| `admin1` | `router-braga`, `switch-porto` |
| `admin2` | `ap-guimaraes` |

Experimentar: `python admin.py --id admin1 enviar ap-guimaraes "show"` é recusado
pelo controlador (sem permissão).

O ficheiro de permissões é manual: `dados/entidades/controlador/permissoes.json`
(relido a cada pedido, não é preciso reiniciar). O registo das entidades está em
`dados/entidades/controlador/registo.json`.

### Identidades personalizadas

```bash
python setup_pki.py iniciar --forcar \
    --admins alice bob \
    --equipamentos r1 r2 r3 \
    --perm alice=r1,r2 bob=r3
```

`--forcar` apaga `./dados` (chaves e estado incluídos) antes de recriar.

### Opções comuns

`--raiz <pasta>` (por omissão `dados`), `--host`, `--porta` (por omissão 8443).
O controlador, o administrador e o equipamento têm de usar a mesma `--raiz`
nesta demonstração, porque correm na mesma máquina.

Proteção opcional das chaves privadas em disco: definir `CSR_PASSPHRASE` antes
do `setup_pki.py iniciar` e voltar a defini-la (igual) ao arrancar cada entidade.

## Revogação

```bash
python setup_pki.py revogar admin1                 # todos os certificados de admin1
python setup_pki.py revogar admin1 --tipo sig      # só a chave de assinatura
```

A CRL (`dados/pki/crl.pem`) é consultada pelo controlador e pelos clientes a
cada verificação; não é preciso reiniciar nada.

## Testes automáticos

```bash
python testes.py
```

Cria uma instalação temporária, arranca o controlador numa porta livre e executa
59 verificações: fluxo normal, controlo de acesso, autenticação TLS, ataques de
um controlador malicioso (alterar instrução, redirecionar, forjar, repetir,
adulterar ou trocar resultados), cancelamento, validação de instruções e
revogação. Termina com código 0 se tudo passar. O GitHub Actions também executa a compilação e esta bateria em Python 3.10 e 3.13.

## Notas de funcionamento

- **Equipamento:** `obter_pendentes` verifica cada comando (cadeia de
  certificados, CRL, assinatura, destinatário), regista-o como executado
  **antes** de o executar e executa-os por ordem de `timestamp`. Um bloqueio
  de ficheiro impede duas instâncias locais de processarem simultaneamente o
  mesmo estado. O resultado fica guardado localmente até ser enviado com
  `reportar_<id_cmd>`.
- **Controlador:** guarda `estado.json` (comandos e resultados cifrados) e
  `auditoria.log` (com as instruções em claro, para auditoria).
- **Estados:** `pendente` → `executado` (quando o resultado chega ao controlador)
  ou `cancelado`.
- **Cancelamento:** só é possível enquanto o comando ainda não tiver sido
  disponibilizado ao equipamento. Quando o controlador entrega a lista de
  pendentes, persiste essa informação e recusa um cancelamento posterior.
  O estado funcional continua a ser `pendente` até chegar o resultado, como
  definido no enunciado. Se o equipamento ficar indisponível depois da
  disponibilização, o comando continua pendente e poderá ser obtido novamente;
  o registo local anti-replay evita uma segunda execução.
- Os testes de ataque simulam um controlador malicioso editando
  `estado.json`; o controlador relê esse ficheiro a cada pedido.
