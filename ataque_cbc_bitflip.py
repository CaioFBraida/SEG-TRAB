"""
ataque_cbc_bitflip.py
Ataque de bit-flipping contra AES em modo CBC.

Como o CBC decifra o primeiro bloco:
    texto[0] = Decifra(cifrado[0]) XOR IV

Se eu alterar um byte do IV, o mesmo byte do texto decifrado muda
exatamente do jeito que eu quiser, sem precisar da chave:
    novo_IV[j] = IV[j] XOR letra_original XOR letra_desejada

(O mesmo vale para qualquer bloco: mexer no bloco cifrado anterior
altera o bloco seguinte, mas aí o bloco mexido vira "lixo".
Usando o IV fica mais simples, porque não estraga nenhum bloco.)
"""

from servico_vulneravel import gerar_cookie_cbc, ler_cookie_cbc

# ---------------------------------------------------------------------
# PASSO 1 - Pedir um cookie normal ao servidor
# ---------------------------------------------------------------------
print("=== PASSO 1: cookie normal ===")
cookie = gerar_cookie_cbc("caio")
texto, eh_admin = ler_cookie_cbc(cookie)
print("Cookie cifrado:", cookie.hex())
print("Servidor leu:  ", texto)
print("É admin?       ", eh_admin)
print()

# ---------------------------------------------------------------------
# PASSO 2 - Tentativa ingênua: colocar "admin=true" no nome
# ---------------------------------------------------------------------
print("=== PASSO 2: tentativa ingênua (falha) ===")
cookie_teste = gerar_cookie_cbc("caio;admin=true")
texto, eh_admin = ler_cookie_cbc(cookie_teste)
print("Servidor leu:  ", texto)
print("É admin?       ", eh_admin, "(o servidor removeu ';' e '=')")
print()

# ---------------------------------------------------------------------
# PASSO 3 - Ataque: alterar o IV para trocar "false" por "true;"
# O texto é "admin=false;usuario=caio" -> "false" começa na posição 6
# ---------------------------------------------------------------------
print("=== PASSO 3: ataque de bit-flipping ===")
original = b"false"
desejado = b"true;"   # mesmo tamanho (5 letras)
posicao = 6           # "admin=" tem 6 caracteres

cookie_alterado = bytearray(cookie)
for j in range(len(original)):
    # XOR com (original XOR desejado) troca uma letra pela outra
    cookie_alterado[posicao + j] ^= original[j] ^ desejado[j]

texto, eh_admin = ler_cookie_cbc(bytes(cookie_alterado))
print("Cookie alterado:", bytes(cookie_alterado).hex())
print("Servidor leu:   ", texto)
print("É admin?        ", eh_admin)
print()

if eh_admin:
    print("ATAQUE FUNCIONOU: virei admin sem conhecer a chave!")
else:
    print("Ataque falhou.")
