"""
core/encrypt_flow.py
--------------------
FLUJO COMPLETO DE CIFRADO HÍBRIDO.

Este módulo orquesta los 6 pasos del algoritmo de cifrado en el orden exacto:

    Paso 1 → Salt           : agrega timestamp al mensaje
    Paso 2 → Firma Digital  : SHA-256 del mensaje salteado, firmado con RSA privada
    Paso 3 → Vigenère       : cifra los bytes del mensaje salteado (mod 256)
    Paso 4 → AES-256        : cifra el resultado Vigenère con clave de sesión
    Paso 5 → RSA Público    : cifra la clave AES con la clave pública del servidor
    Paso 6 → Empaquetado    : agrupa criptograma + clave cifrada + firma en un dict

El resultado es un paquete serializable (dict con valores en Base64) que puede
transmitirse por cualquier canal (red, Telegram, etc.).
"""

import base64
import json

from src.salt import agregar_salt
from src.sha_sign import firmar_mensaje
from src.vigenere import cifrar_vigenere, CLAVE_VIGENERE
from src.aes_cipher import generar_clave_aes, cifrar_aes
from src.rsa_cipher import cifrar_con_rsa_publica


def cifrar_mensaje(
    mensaje: str,
    ruta_clave_privada_cliente: str = "keys/client_private.pem",
    ruta_clave_publica_servidor: str = "keys/server_public.pem",
) -> dict:
    """
    Ejecuta el flujo completo de cifrado híbrido sobre un mensaje de texto.

    Imprime en consola el estado de cada paso para facilitar la depuración
    y la demostración con breakpoints en la sustentación.

    Parámetros:
        mensaje:                     texto plano a proteger
        ruta_clave_privada_cliente:  archivo client_private.pem (firma digital)
        ruta_clave_publica_servidor: archivo server_public.pem  (cifra clave AES)

    Retorna:
        dict con cuatro campos en Base64:
            criptograma_aes   → resultado final del cifrado AES
            iv                → vector de inicialización AES (necesario para descifrar)
            clave_aes_cifrada → clave AES protegida con RSA público del servidor
            firma_digital     → hash SHA-256 firmado con RSA privada del cliente
    """
    _separador()
    print("  INICIO DEL PROCESO DE CIFRADO HÍBRIDO")
    _separador()

    # ------------------------------------------------------------------
    # PASO 1: Agregar salt con timestamp al mensaje original
    # ------------------------------------------------------------------
    print(f"\n[PASO 1] SALT")
    print(f"  Mensaje original  : {mensaje}")
    mensaje_salteado = agregar_salt(mensaje)
    print(f"  Mensaje con salt  : {mensaje_salteado}")

    # ------------------------------------------------------------------
    # PASO 2: Firma digital → SHA-256 del mensaje salteado + RSA privada
    # ------------------------------------------------------------------
    print(f"\n[PASO 2] FIRMA DIGITAL (SHA-256 + RSA privada del cliente)")
    firma = firmar_mensaje(mensaje_salteado, ruta_clave_privada_cliente)
    print(f"  Firma (primeros 32 bytes hex): {firma.hex()[:64]}...")
    print(f"  Longitud de la firma: {len(firma)} bytes")

    # ------------------------------------------------------------------
    # PASO 3: Cifrado Vigenère modificado (mod 256, nivel de bytes)
    # ------------------------------------------------------------------
    print(f"\n[PASO 3] CIFRADO VIGENÈRE MODIFICADO (mod 256)")
    print(f"  Clave Vigenère: '{CLAVE_VIGENERE}'")
    texto_bytes = mensaje_salteado.encode("utf-8")
    texto_vigenere = cifrar_vigenere(texto_bytes, CLAVE_VIGENERE)
    print(f"  Entrada  (hex): {texto_bytes.hex()[:64]}...")
    print(f"  Salida   (hex): {texto_vigenere.hex()[:64]}...")

    # ------------------------------------------------------------------
    # PASO 4: Cifrado AES-256 con clave de sesión aleatoria
    # ------------------------------------------------------------------
    print(f"\n[PASO 4] CIFRADO AES-256 (clave de sesión aleatoria)")
    clave_aes = generar_clave_aes()
    criptograma_aes, iv = cifrar_aes(texto_vigenere, clave_aes)
    print(f"  Clave AES (hex) : {clave_aes.hex()}")
    print(f"  IV        (hex) : {iv.hex()}")
    print(f"  Criptograma (hex primeros 32B): {criptograma_aes.hex()[:64]}...")

    # ------------------------------------------------------------------
    # PASO 5: Cifrar la clave AES con RSA pública del servidor
    # ------------------------------------------------------------------
    print(f"\n[PASO 5] CIFRADO DE CLAVE AES CON RSA PÚBLICO DEL SERVIDOR")
    clave_aes_cifrada = cifrar_con_rsa_publica(clave_aes, ruta_clave_publica_servidor)
    print(f"  Clave AES cifrada (hex primeros 32B): {clave_aes_cifrada.hex()[:64]}...")
    print(f"  Longitud: {len(clave_aes_cifrada)} bytes")

    # ------------------------------------------------------------------
    # PASO 6: Empaquetar todos los componentes en Base64
    # ------------------------------------------------------------------
    print(f"\n[PASO 6] EMPAQUETADO FINAL")
    paquete = {
        "criptograma_aes":   base64.b64encode(criptograma_aes).decode(),
        "iv":                base64.b64encode(iv).decode(),
        "clave_aes_cifrada": base64.b64encode(clave_aes_cifrada).decode(),
        "firma_digital":     base64.b64encode(firma).decode(),
    }

    # Mostrar resumen del paquete (truncado para legibilidad)
    resumen = {k: v[:40] + "..." for k, v in paquete.items()}
    print("  Paquete cifrado (Base64, truncado):")
    print(json.dumps(resumen, indent=4))

    _separador()
    print("  CIFRADO COMPLETADO — Paquete listo para transmitir")
    _separador()

    return paquete


def _separador() -> None:
    """Imprime una línea separadora para organizar la salida de consola."""
    print("\n" + "=" * 56)
