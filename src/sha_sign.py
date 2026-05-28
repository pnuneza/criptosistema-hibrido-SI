"""
src/sha_sign.py
---------------
Módulo de FIRMA DIGITAL (SHA-256 + RSA).

¿Qué es una firma digital?
    Una firma digital garantiza DOS cosas:
      1. Autenticidad : el mensaje fue creado por quien dice ser (cliente)
      2. Integridad   : el mensaje no fue alterado durante la transmisión

¿Cómo funciona en este sistema?
    FIRMA (cliente):
        a) Se calcula el hash SHA-256 del mensaje salteado
        b) Ese hash se CIFRA con la clave RSA privada del cliente
        c) El resultado es la "firma digital"

    VERIFICACIÓN (servidor):
        a) Se calcula el hash SHA-256 del mensaje salteado recibido
        b) Se DESCIFRA la firma con la clave RSA pública del cliente
        c) Si ambos hashes coinciden → mensaje auténtico y no alterado

    Esto usa el esquema PKCS#1 v1.5 de PyCryptodome.
"""

from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256


def firmar_mensaje(mensaje: str, ruta_clave_privada: str) -> bytes:
    """
    Genera la firma digital de un mensaje usando SHA-256 + RSA privada.

    Pasos internos:
        1. Codifica el mensaje a bytes (UTF-8)
        2. Calcula el hash SHA-256
        3. Firma el hash con la clave RSA privada del cliente

    Parámetros:
        mensaje:             texto a firmar (ya incluye el salt)
        ruta_clave_privada:  ruta al archivo client_private.pem

    Retorna:
        bytes de la firma digital (256 bytes para clave de 2048 bits)
    """
    # Paso 1 y 2: calcular SHA-256 del mensaje
    hash_mensaje = SHA256.new(mensaje.encode("utf-8"))

    # Paso 3: cargar clave privada y firmar el hash
    with open(ruta_clave_privada, "rb") as archivo:
        clave_privada = RSA.import_key(archivo.read())

    firma = pkcs1_15.new(clave_privada).sign(hash_mensaje)
    return firma


def verificar_firma(mensaje: str, firma: bytes, ruta_clave_publica: str) -> bool:
    """
    Verifica la autenticidad e integridad del mensaje con la clave pública.

    Pasos internos:
        1. Recalcula el hash SHA-256 del mensaje recibido
        2. Usa la clave pública del cliente para verificar la firma
        3. Si coincide → True; si fue alterado o es falso → False

    Parámetros:
        mensaje:            texto recibido (con salt) para comparar
        firma:              bytes de la firma digital a verificar
        ruta_clave_publica: ruta al archivo client_public.pem

    Retorna:
        True si la firma es válida, False si el mensaje fue alterado
    """
    # Recalcular hash del mensaje recibido
    hash_mensaje = SHA256.new(mensaje.encode("utf-8"))

    # Cargar clave pública del cliente
    with open(ruta_clave_publica, "rb") as archivo:
        clave_publica = RSA.import_key(archivo.read())

    try:
        # pkcs1_15.verify lanza excepción si la firma NO coincide
        pkcs1_15.new(clave_publica).verify(hash_mensaje, firma)
        return True
    except (ValueError, TypeError):
        # ValueError: firma inválida / mensaje alterado
        return False
