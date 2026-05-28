"""
src/aes_cipher.py
-----------------
Módulo de CIFRADO SIMÉTRICO AES-256.

¿Qué es AES-256?
    AES (Advanced Encryption Standard) es el algoritmo de cifrado simétrico
    más usado en el mundo. Con clave de 256 bits es prácticamente irrompible
    por fuerza bruta (2^256 combinaciones posibles).

    "Simétrico" significa que se usa LA MISMA clave para cifrar y descifrar.

Modo CBC (Cipher Block Chaining):
    - Los datos se dividen en bloques de 16 bytes
    - Cada bloque cifrado depende del bloque anterior → no hay patrones repetidos
    - Requiere un IV (Vector de Inicialización) aleatorio de 16 bytes
    - El IV no es secreto, se transmite junto al criptograma

¿Por qué AES + RSA (cifrado híbrido)?
    RSA es muy lento para datos grandes.
    AES es muy rápido pero necesita compartir la clave de forma segura.
    Solución híbrida: AES cifra el MENSAJE, RSA cifra la CLAVE AES.
"""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


def generar_clave_aes() -> bytes:
    """
    Genera una clave AES-256 completamente aleatoria.

    Retorna:
        32 bytes aleatorios criptográficamente seguros (256 bits)
        Esta clave es única por cada mensaje enviado (clave de sesión)
    """
    return get_random_bytes(32)  # 32 bytes × 8 bits = 256 bits


def cifrar_aes(datos: bytes, clave: bytes) -> tuple:
    """
    Cifra datos binarios usando AES-256 en modo CBC.

    Proceso:
        1. Genera un IV aleatorio de 16 bytes (diferente en cada llamada)
        2. Aplica padding PKCS#7 para completar el último bloque de 16 bytes
        3. Cifra todos los bloques encadenados con el IV inicial

    Parámetros:
        datos: bytes a cifrar (puede ser cualquier contenido binario)
        clave: clave AES de exactamente 32 bytes (generada con generar_clave_aes)

    Retorna:
        (criptograma, iv) → ambos como bytes
        El IV debe guardarse junto al criptograma para poder descifrar
    """
    iv = get_random_bytes(16)             # IV único por mensaje → evita ataques de replay
    cifrador = AES.new(clave, AES.MODE_CBC, iv)
    criptograma = cifrador.encrypt(pad(datos, AES.block_size))
    return criptograma, iv


def descifrar_aes(criptograma: bytes, clave: bytes, iv: bytes) -> bytes:
    """
    Descifra datos cifrados con AES-256 CBC.

    Proceso:
        1. Recrea el objeto AES con la misma clave e IV del cifrado
        2. Descifra todos los bloques
        3. Elimina el padding PKCS#7 del último bloque

    Parámetros:
        criptograma: bytes cifrados obtenidos de cifrar_aes()
        clave:       la misma clave AES usada para cifrar
        iv:          el mismo IV generado durante el cifrado

    Retorna:
        bytes originales antes del cifrado AES
    """
    cifrador = AES.new(clave, AES.MODE_CBC, iv)
    datos = unpad(cifrador.decrypt(criptograma), AES.block_size)
    return datos
