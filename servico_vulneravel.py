"""
servico_vulneravel.py
Simula um "servidor" que usa AES de forma ERRADA (ECB e CBC sem autenticação)
e uma versão CORRETA com AES-GCM.

O atacante NÃO conhece a CHAVE nem o SEGREDO.
Ele só pode chamar as funções abaixo, como se fossem requisições ao servidor.
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

TAM_BLOCO = 16  # o AES sempre trabalha com blocos de 16 bytes

# Chave secreta (AES-128). É gerada de novo a cada execução,
# então o atacante nunca tem como saber qual é.
CHAVE = get_random_bytes(16)

# Informação secreta que o servidor guarda (o atacante quer descobrir isso)
SEGREDO = b"Dado sigiloso guardado - ex dados cartao"


# =====================================================================
# SERVIÇO 1 - AES em modo ECB (vulnerável)
# =====================================================================
def cifrar_ecb(entrada_usuario: bytes) -> bytes:
    """
    Recebe um texto do usuário, junta com o SEGREDO e devolve tudo cifrado.
    Ex.: entrada "AAA" -> cifra("AAA" + SEGREDO)

    Problema: no ECB cada bloco é cifrado sozinho, então blocos iguais
    geram resultados iguais. Isso permite o ataque byte a byte.
    """
    cifra = AES.new(CHAVE, AES.MODE_ECB)
    return cifra.encrypt(pad(entrada_usuario + SEGREDO, TAM_BLOCO))


# =====================================================================
# SERVIÇO 2 - Cookie de login com AES em modo CBC (vulnerável)
# =====================================================================
def gerar_cookie_cbc(nome: str) -> bytes:
    """
    Gera um cookie cifrado para o usuário, no formato:
        admin=false;usuario=<nome>
    O cookie devolvido é: IV (16 bytes) + texto cifrado.
    """
    # Remove ";" e "=" para o usuário não conseguir digitar "admin=true" no nome
    nome = nome.replace(";", "").replace("=", "")
    texto = ("admin=false;usuario=" + nome).encode()

    iv = get_random_bytes(TAM_BLOCO)
    cifra = AES.new(CHAVE, AES.MODE_CBC, iv)
    return iv + cifra.encrypt(pad(texto, TAM_BLOCO))


def ler_cookie_cbc(cookie: bytes):
    """
    Decifra o cookie e verifica se o usuário é admin.
    Problema: o servidor não tem como saber se o cookie foi ALTERADO,
    ele só decifra e confia no resultado.
    Retorna (texto_decifrado, eh_admin).
    """
    iv = cookie[:TAM_BLOCO]
    cifrado = cookie[TAM_BLOCO:]

    cifra = AES.new(CHAVE, AES.MODE_CBC, iv)
    texto = unpad(cifra.decrypt(cifrado), TAM_BLOCO).decode()

    campos = texto.split(";")
    eh_admin = "admin=true" in campos
    return texto, eh_admin


# =====================================================================
# SERVIÇO 3 - O mesmo cookie, mas com AES-GCM (correto)
# =====================================================================
def gerar_cookie_gcm(nome: str) -> bytes:
    """
    Mesmo cookie do serviço 2, mas cifrado com AES-GCM.
    O GCM cifra E gera uma "tag" (lacre) que detecta qualquer alteração.
    O cookie devolvido é: nonce (16) + tag (16) + texto cifrado.
    """
    nome = nome.replace(";", "").replace("=", "")
    texto = ("admin=false;usuario=" + nome).encode()

    cifra = AES.new(CHAVE, AES.MODE_GCM)  # o nonce é gerado automaticamente
    cifrado, tag = cifra.encrypt_and_digest(texto)
    return cifra.nonce + tag + cifrado


def ler_cookie_gcm(cookie: bytes):
    """
    Decifra e VERIFICA a tag. Se qualquer bit do cookie foi alterado,
    decrypt_and_verify gera um erro (ValueError) e o cookie é rejeitado.
    Retorna (texto_decifrado, eh_admin).
    """
    nonce = cookie[:16]
    tag = cookie[16:32]
    cifrado = cookie[32:]

    cifra = AES.new(CHAVE, AES.MODE_GCM, nonce=nonce)
    texto = cifra.decrypt_and_verify(cifrado, tag).decode()

    campos = texto.split(";")
    eh_admin = "admin=true" in campos
    return texto, eh_admin
