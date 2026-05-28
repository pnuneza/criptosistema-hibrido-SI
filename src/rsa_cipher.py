"""
src/rsa_cipher.py
-----------------
Módulo de CIFRADO ASIMÉTRICO RSA (para transportar la clave AES).

¿Qué es RSA?
    RSA es el algoritmo de clave pública más conocido. Se basa en la
    dificultad matemática de factorizar números primos muy grandes.

    Usa DOS claves matemáticamente relacionadas:
      - Clave PÚBLICA : cualquiera puede cifrar con ella
      - Clave PRIVADA : solo el dueño puede descifrar

¿Para qué se usa RSA en este sistema?
    No para cifrar el mensaje (RSA es lento y tiene límite de tamaño),
    sino para cifrar la CLAVE AES de sesión:

        Emisor : cifra la clave AES con la clave PÚBLICA del servidor
        Servidor: descifra la clave AES con su clave PRIVADA

    Así, solo el servidor puede obtener la clave AES y leer el mensaje.

Padding OAEP:
    Se usa OAEP (Optimal Asymmetric Encryption Padding) que es más seguro
    que el padding simple PKCS#1 v1.5 para cifrado. Incluye aleatoriedad
    interna para que el mismo dato produzca cifrados diferentes.
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP


def cifrar_con_rsa_publica(datos: bytes, ruta_clave_publica: str) -> bytes:
    """
    Cifra datos con la clave RSA pública del servidor.

    Uso principal: cifrar la clave de sesión AES para que SOLO el servidor
    pueda recuperarla con su clave privada.

    Limitación: RSA-2048 con OAEP puede cifrar máximo ~190 bytes.
    Esto es suficiente para una clave AES de 32 bytes.

    Parámetros:
        datos:              bytes a cifrar (la clave AES de 32 bytes)
        ruta_clave_publica: ruta al archivo server_public.pem

    Retorna:
        bytes cifrados con RSA-OAEP (256 bytes para clave de 2048 bits)
    """
    with open(ruta_clave_publica, "rb") as archivo:
        clave_publica = RSA.import_key(archivo.read())

    cifrador = PKCS1_OAEP.new(clave_publica)
    return cifrador.encrypt(datos)


def descifrar_con_rsa_privada(datos_cifrados: bytes, ruta_clave_privada: str) -> bytes:
    """
    Descifra datos usando la clave RSA privada del servidor.

    Solo el servidor puede ejecutar esto, ya que requiere la clave privada
    que nunca abandona el servidor.

    Parámetros:
        datos_cifrados:    bytes cifrados con cifrar_con_rsa_publica()
        ruta_clave_privada: ruta al archivo server_private.pem

    Retorna:
        bytes originales (la clave AES de 32 bytes recuperada)
    """
    with open(ruta_clave_privada, "rb") as archivo:
        clave_privada = RSA.import_key(archivo.read())

    cifrador = PKCS1_OAEP.new(clave_privada)
    return cifrador.decrypt(datos_cifrados)
