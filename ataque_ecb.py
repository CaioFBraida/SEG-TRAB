"""
ataque_ecb.py
Ataque de recuperação byte a byte contra AES em modo ECB.

Ideia: o servidor cifra (minha_entrada + SEGREDO).
Controlando o tamanho da minha entrada, eu "empurro" o segredo para que
só UMA letra desconhecida fique no fim de um bloco. Depois testo as 256
possibilidades até achar o bloco igual. Repito até descobrir tudo.

Não usamos a chave em nenhum momento!
"""

from servico_vulneravel import cifrar_ecb, TAM_BLOCO


def pegar_bloco(dados, numero):
    """Retorna o bloco de número 'numero' (cada bloco tem 16 bytes)."""
    inicio = numero * TAM_BLOCO
    return dados[inicio:inicio + TAM_BLOCO]


# ---------------------------------------------------------------------
# PASSO 0 - Mostrar o problema do ECB: blocos iguais -> cifras iguais
# ---------------------------------------------------------------------
print("=== PASSO 0: o problema do ECB ===")
cifrado = cifrar_ecb(b"A" * 32)  # 32 letras A = 2 blocos iguais
print("Bloco 1 cifrado:", pegar_bloco(cifrado, 0).hex())
print("Bloco 2 cifrado:", pegar_bloco(cifrado, 1).hex())
print("Os dois blocos são iguais?", pegar_bloco(cifrado, 0) == pegar_bloco(cifrado, 1))
print()

# ---------------------------------------------------------------------
# PASSO 1 - Descobrir o tamanho do segredo
# Vou aumentando a entrada de 1 em 1 até o texto cifrado ganhar mais um bloco.
# ---------------------------------------------------------------------
print("=== PASSO 1: descobrindo o tamanho do segredo ===")
tamanho_inicial = len(cifrar_ecb(b""))
tamanho_segredo = 0
for i in range(1, TAM_BLOCO + 1):
    if len(cifrar_ecb(b"A" * i)) > tamanho_inicial:
        tamanho_segredo = tamanho_inicial - i
        break
print("Tamanho do segredo:", tamanho_segredo, "bytes")
print()

# ---------------------------------------------------------------------
# PASSO 2 - Descobrir o segredo letra por letra
# ---------------------------------------------------------------------
print("=== PASSO 2: descobrindo o segredo byte a byte ===")
descoberto = b""

for i in range(tamanho_segredo):
    # Quantos "A" preciso para a próxima letra secreta cair no fim de um bloco
    preenchimento = b"A" * (TAM_BLOCO - 1 - (i % TAM_BLOCO))
    numero_bloco = i // TAM_BLOCO

    # Bloco "alvo": o servidor cifra AAAA...A + segredo
    # e a última posição desse bloco é a letra que ainda não conheço
    alvo = pegar_bloco(cifrar_ecb(preenchimento), numero_bloco)

    # Testo as 256 possibilidades para essa letra
    for byte in range(256):
        tentativa = preenchimento + descoberto + bytes([byte])
        if pegar_bloco(cifrar_ecb(tentativa), numero_bloco) == alvo:
            descoberto += bytes([byte])
            print(f"Byte {i + 1:2d}: {descoberto.decode()}")
            break

print()
print("SEGREDO RECUPERADO:", descoberto.decode())
