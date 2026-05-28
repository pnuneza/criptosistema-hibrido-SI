"""
generate_keys.py
----------------
Genera los pares de claves RSA necesarios para el sistema de mensajería cifrada.

Se generan DOS pares de claves:
  - Cliente : quien ENVÍA el mensaje  → firma con su clave privada
  - Servidor: quien RECIBE el mensaje → descifra con su clave privada

Cada par contiene:
  - Clave privada (.pem): se guarda de forma segura, NUNCA se comparte
  - Clave pública  (.pem): se comparte libremente para cifrar/verificar

Ejecutar UNA SOLA VEZ antes de usar el sistema:
    python generate_keys.py
"""

from Crypto.PublicKey import RSA
import os


def generar_par_claves(bits: int = 2048) -> tuple:
    """
    Genera un par de claves RSA (privada + pública).

    Parámetro:
        bits: tamaño de la clave en bits (2048 es el estándar seguro actual)

    Retorna:
        (clave_privada_pem, clave_publica_pem) como bytes en formato PEM
    """
    print(f"  Generando clave RSA de {bits} bits... ", end="", flush=True)
    clave = RSA.generate(bits)
    clave_privada = clave.export_key()               # contiene D, P, Q → SECRETA
    clave_publica = clave.publickey().export_key()   # contiene solo N, E → pública
    print("OK")
    return clave_privada, clave_publica


def guardar_clave(ruta: str, contenido: bytes) -> None:
    """
    Escribe una clave RSA en disco en formato PEM.

    Parámetros:
        ruta:      ruta completa del archivo de destino
        contenido: bytes PEM de la clave a guardar
    """
    with open(ruta, "wb") as archivo:
        archivo.write(contenido)


def generar_todas_las_claves() -> None:
    """
    Genera y guarda en keys/ los cuatro archivos de claves RSA:

        client_private.pem  ← clave privada del cliente (firma mensajes)
        client_public.pem   ← clave pública  del cliente (verifica firmas)
        server_private.pem  ← clave privada del servidor (descifra clave AES)
        server_public.pem   ← clave pública  del servidor (cifra clave AES)
    """
    os.makedirs("keys", exist_ok=True)

    print("\n" + "=" * 52)
    print("   GENERACIÓN DE CLAVES RSA PARA EL SISTEMA")
    print("=" * 52)

    # --- Par de claves del CLIENTE ---
    print("\n[1/2] Generando claves del CLIENTE:")
    priv_cli, pub_cli = generar_par_claves()
    guardar_clave("keys/client_private.pem", priv_cli)
    guardar_clave("keys/client_public.pem", pub_cli)
    print("      Guardadas:")
    print("        keys/client_private.pem")
    print("        keys/client_public.pem")

    # --- Par de claves del SERVIDOR ---
    print("\n[2/2] Generando claves del SERVIDOR:")
    priv_srv, pub_srv = generar_par_claves()
    guardar_clave("keys/server_private.pem", priv_srv)
    guardar_clave("keys/server_public.pem", pub_srv)
    print("      Guardadas:")
    print("        keys/server_private.pem")
    print("        keys/server_public.pem")

    print("\n" + "=" * 52)
    print("   Claves generadas correctamente en keys/")
    print("=" * 52 + "\n")


if __name__ == "__main__":
    generar_todas_las_claves()
