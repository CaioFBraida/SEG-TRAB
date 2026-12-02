"""
comparacao_gcm.py
Repete a ideia do ataque de bit-flipping, agora contra o cookie em AES-GCM.

O GCM é uma cifragem AUTENTICADA: além de cifrar, ele gera uma tag
(um "lacre") calculada com a chave. Se qualquer bit do cookie for alterado,
a tag não confere e o servidor rejeita o cookie.
"""

from servico_vulneravel import (
    gerar_cookie_cbc, ler_cookie_cbc,
    gerar_cookie_gcm, ler_cookie_gcm,
)

original = b"false"
desejado = b"true;"
posicao = 6  # posição de "false" dentro de "admin=false;usuario=caio"


def trocar_bytes(cookie, inicio):
    """Aplica o XOR que troca 'false' por 'true;' a partir de 'inicio'."""
    alterado = bytearray(cookie)
    for j in range(len(original)):
        alterado[inicio + j] ^= original[j] ^ desejado[j]
    return bytes(alterado)


# ---------------------------------------------------------------------
# 1) CBC: o ataque funciona
# ---------------------------------------------------------------------
print("=== CBC (sem autenticação) ===")
cookie_cbc = gerar_cookie_cbc("caio")
cookie_cbc = trocar_bytes(cookie_cbc, posicao)  # altera o IV
texto, eh_admin = ler_cookie_cbc(cookie_cbc)
print("Servidor leu:", texto)
print("É admin?     ", eh_admin)
print()

# ---------------------------------------------------------------------
# 2) GCM: o mesmo ataque é detectado
# Cookie GCM = nonce (16) + tag (16) + cifrado
# No GCM cada byte cifrado corresponde a um byte do texto,
# então a letra da posição 6 está no byte 32 + 6 do cookie.
# ---------------------------------------------------------------------
print("=== GCM (cifragem autenticada) ===")
cookie_gcm = gerar_cookie_gcm("caio")
texto, eh_admin = ler_cookie_gcm(cookie_gcm)
print("Cookie original -> servidor leu:", texto, "| admin:", eh_admin)

cookie_gcm_alterado = trocar_bytes(cookie_gcm, 32 + posicao)
try:
    texto, eh_admin = ler_cookie_gcm(cookie_gcm_alterado)
    print("Servidor leu:", texto, "| admin:", eh_admin)
except ValueError:
    print("Cookie alterado -> REJEITADO: a tag não confere (mensagem adulterada)")
