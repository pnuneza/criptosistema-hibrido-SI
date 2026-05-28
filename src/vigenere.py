"""
src/vigenere.py
---------------
Módulo de CIFRADO VIGENÈRE MODIFICADO (operación a nivel de bytes, mod 256).

¿Qué es el cifrado Vigenère clásico?
    El Vigenère clásico opera sobre letras del alfabeto (mod 26).
    Se usa una clave repetida que se suma letra a letra al mensaje.

¿Qué cambia en esta versión modificada?
    - Opera sobre BYTES (valores 0-255) en lugar de letras
    - El módulo es 256 en lugar de 26
    - Funciona con cualquier dato binario, no solo texto ASCII
    - Esto lo hace compatible con datos cifrados por otros algoritmos

Fórmula de cifrado  : C[i] = (M[i] + K[i mod len(K)]) mod 256
Fórmula de descifrado: M[i] = (C[i] - K[i mod len(K)]) mod 256

Donde:
    M[i] = byte i del mensaje original
    K[i] = byte i de la clave (ciclando si la clave es más corta)
    C[i] = byte i del mensaje cifrado
"""

# Clave compartida Vigenère (conocida por cliente y servidor)
# En un sistema real se intercambiaría de forma segura
CLAVE_VIGENERE = "ClaveMaestraVigenere2024"


def cifrar_vigenere(texto: bytes, clave: str = CLAVE_VIGENERE) -> bytes:
    """
    Aplica el cifrado Vigenère modificado (byte a byte, mod 256).

    Cada byte del texto se suma al byte correspondiente de la clave.
    La clave se repite cíclicamente si el texto es más largo.

    Parámetros:
        texto: datos en bytes a cifrar (puede ser cualquier contenido binario)
        clave: clave secreta compartida entre cliente y servidor

    Retorna:
        bytes cifrados con Vigenère modificado
    """
    clave_bytes = clave.encode("utf-8")
    longitud_clave = len(clave_bytes)

    resultado = bytearray()
    for i, byte_mensaje in enumerate(texto):
        byte_clave = clave_bytes[i % longitud_clave]   # cicla la clave
        byte_cifrado = (byte_mensaje + byte_clave) % 256  # mod 256 → siempre 0-255
        resultado.append(byte_cifrado)

    return bytes(resultado)


def descifrar_vigenere(texto_cifrado: bytes, clave: str = CLAVE_VIGENERE) -> bytes:
    """
    Invierte el cifrado Vigenère modificado (byte a byte, mod 256).

    Cada byte cifrado se resta al byte correspondiente de la clave.
    Python maneja automáticamente los negativos con el operador % 256.

    Parámetros:
        texto_cifrado: bytes cifrados con cifrar_vigenere()
        clave:         la misma clave secreta usada para cifrar

    Retorna:
        bytes originales antes del cifrado Vigenère
    """
    clave_bytes = clave.encode("utf-8")
    longitud_clave = len(clave_bytes)

    resultado = bytearray()
    for i, byte_cifrado in enumerate(texto_cifrado):
        byte_clave = clave_bytes[i % longitud_clave]
        # En Python, (-5) % 256 = 251 → el módulo siempre da positivo
        byte_original = (byte_cifrado - byte_clave) % 256
        resultado.append(byte_original)

    return bytes(resultado)
