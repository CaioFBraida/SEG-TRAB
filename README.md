# Ataques a modos de operação de cifras de bloco (ECB e CBC) e comparação com AES-GCM

Trabalho final da disciplina **DCC075 – Segurança da Informação (UFJF)**
Grupo 17 – Caio Fonseca Braida

O projeto implementa um **serviço vulnerável** em Python que usa AES de forma incorreta e
demonstra, na prática, dois ataques que funcionam **sem conhecer a chave**:

1. **Recuperação byte a byte em ECB**: descobre um segredo guardado pelo servidor.
2. **Bit-flipping em CBC**: altera um cookie cifrado de `admin=false` para `admin=true`.

Depois, o mesmo cookie é protegido com **AES-GCM** (cifragem autenticada) e o ataque passa a ser detectado.

## Estrutura

| Arquivo | O que faz |
|---|---|
| `servico_vulneravel.py` | "Servidor": cifra em ECB, gera e lê cookies em CBC e em GCM. A chave é aleatória e o atacante não tem acesso a ela |
| `ataque_ecb.py` | Ataque de recuperação byte a byte contra o ECB |
| `ataque_cbc_bitflip.py` | Ataque de bit-flipping contra o cookie em CBC |
| `comparacao_gcm.py` | Repete o bit-flipping no CBC (funciona) e no GCM (é rejeitado) |
| `requirements.txt` | Dependência do projeto (`pycryptodome`) |

## Reprodutibilidade

Este repositório foi organizado seguindo as diretrizes de **artefatos do SBSeg**
([selos de artefatos SBSeg 2026](https://doc-artefatos.github.io/sbseg2026/)), cujo processo de
avaliação é inspirado no de SIGCOMM, USENIX, CoNEXT e EuroSys. Os selos possíveis são:

- **Artefatos Disponíveis (SeloD)** — o código está público neste repositório.
- **Artefatos Funcionais (SeloF)** — os scripts executam com um único comando, sem configuração extra.
- **Artefatos Sustentáveis (SeloS)** — código comentado, organizado e com dependências declaradas.
- **Experimentos Reprodutíveis (SeloR)** — qualquer pessoa, no ambiente abaixo, obtém os mesmos
  resultados descritos na seção **Resultados esperados**.

**Ambiente de referência (testado):**

| Item | Versão usada |
|---|---|
| Sistema operacional | Ubuntu 22.04 em WSL (também funciona em Windows, Linux e macOS) |
| Python | 3.12 (requer 3.8 ou superior) |
| Dependência | `pycryptodome` (instalada via `requirements.txt`) |
| Infraestrutura | Nenhuma: não precisa de máquina virtual, container nem rede |

**Determinismo dos resultados.** A chave AES é gerada aleatoriamente a cada execução. Por isso os
valores em hexadecimal (cookies e blocos cifrados) **mudam de uma execução para outra**, mas o
**resultado lógico dos ataques é sempre o mesmo**: o segredo é recuperado por completo, o cookie em
CBC vira `admin=true` e o cookie em GCM é rejeitado. Essa é a propriedade que torna o experimento
reprodutível.

## Requisitos

- Python 3.8 ou superior (testado com Python 3.12)
- Biblioteca [PyCryptodome](https://www.pycryptodome.org/)
- Funciona em Windows, Linux, macOS ou WSL. **Não precisa de máquina virtual nem de rede.**

## Como executar

```bash
# 1. Clonar o repositório
git clone https://github.com/<seu-usuario>/ataques-cifras-bloco.git
cd ataques-cifras-bloco

# 2. (Recomendado) criar e ativar um ambiente virtual
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 3. Instalar a dependência
pip install -r requirements.txt

# 4. Rodar cada demonstração
python ataque_ecb.py
python ataque_cbc_bitflip.py
python comparacao_gcm.py
```

> O ambiente virtual (`.venv`) evita o erro `externally-managed-environment` que ocorre ao instalar
> pacotes direto no sistema em distribuições como Ubuntu/Debian. No Linux/WSL use `python3` e `pip3`.

Cada script leva menos de 1 segundo. Como a chave é gerada a cada execução, os valores em
hexadecimal mudam de uma execução para outra, mas o **resultado dos ataques é sempre o mesmo**.

## Resultados esperados

### `python ataque_ecb.py`
```
=== PASSO 0: o problema do ECB ===
Bloco 1 cifrado: 6e561529031cb6db792404595a04f16b
Bloco 2 cifrado: 6e561529031cb6db792404595a04f16b
Os dois blocos são iguais? True

=== PASSO 1: descobrindo o tamanho do segredo ===
Tamanho do segredo: 40 bytes

=== PASSO 2: descobrindo o segredo byte a byte ===
Byte  1: D
Byte  2: Da
Byte  3: Dad
...
Byte 40: Dado sigiloso guardado - ex dados cartao

SEGREDO RECUPERADO: Dado sigiloso guardado - ex dados cartao
```
> Os valores em hexadecimal do PASSO 0 mudam a cada execução (chave aleatória); o segredo recuperado é sempre o mesmo.

### `python ataque_cbc_bitflip.py`
```
=== PASSO 1: cookie normal ===
Servidor leu:   admin=false;usuario=caio
É admin?        False

=== PASSO 2: tentativa ingênua (falha) ===
Servidor leu:   admin=false;usuario=caioadmintrue
É admin?        False (o servidor removeu ';' e '=')

=== PASSO 3: ataque de bit-flipping ===
Servidor leu:    admin=true;;usuario=caio
É admin?         True

ATAQUE FUNCIONOU: virei admin sem conhecer a chave!
```

### `python comparacao_gcm.py`
```
=== CBC (sem autenticação) ===
Servidor leu: admin=true;;usuario=caio
É admin?      True

=== GCM (cifragem autenticada) ===
Cookie original -> servidor leu: admin=false;usuario=caio | admin: False
Cookie alterado -> REJEITADO: a tag não confere (mensagem adulterada)
```

## Como os ataques funcionam (resumo)

**ECB byte a byte.** No ECB cada bloco de 16 bytes é cifrado de forma independente, então dois blocos
iguais geram o mesmo resultado. O servidor cifra `entrada + SEGREDO`. Enviando 15 letras `A`, o
primeiro bloco fica `AAAAAAAAAAAAAAA?`, em que `?` é a 1ª letra do segredo. O atacante testa as 256
possibilidades para `?` até encontrar o bloco igual e repete o processo para cada letra.

**Bit-flipping em CBC.** No CBC, o primeiro bloco é decifrado como `texto = Dec(C0) XOR IV`. Como o IV
vai junto no cookie, o atacante altera o byte `j` do IV para
`IV[j] XOR letra_original XOR letra_desejada`, e o servidor passa a ler a letra desejada.
Assim, `false` vira `true;`. O CBC garante **confidencialidade**, mas não **integridade**.

**AES-GCM.** O GCM gera uma *tag* de autenticação calculada com a chave. Qualquer alteração no
cookie faz a verificação (`decrypt_and_verify`) falhar e o servidor rejeita a mensagem.

## Boas práticas

- Nunca usar o modo ECB para dados com mais de um bloco.
- Usar cifragem autenticada (AES-GCM ou ChaCha20-Poly1305) em vez de CBC/CTR "puros".
- Nunca reutilizar o par (chave, nonce) no GCM/CTR.
- Se precisar usar CBC, aplicar um MAC no esquema *Encrypt-then-MAC* e não revelar erros de padding.
- Preferir bibliotecas de alto nível (ex.: `cryptography.fernet`) em vez de montar a criptografia "na mão".

## Referências

- Dworkin, M. (2001). *NIST SP 800-38A – Recommendation for Block Cipher Modes of Operation.*
- Dworkin, M. (2007). *NIST SP 800-38D – Recommendation for Galois/Counter Mode (GCM) and GMAC.*
- Stallings, W. (2015). *Criptografia e Segurança de Redes*, 6ª ed. Pearson.
- Cryptopals Crypto Challenges – Set 2 (desafios 12 e 16). https://cryptopals.com/
- Documentação do PyCryptodome. https://www.pycryptodome.org/
- Selos de artefatos SBSeg 2026. https://doc-artefatos.github.io/sbseg2026/