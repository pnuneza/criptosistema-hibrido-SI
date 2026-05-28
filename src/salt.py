"""
src/salt.py
-----------
Módulo de SALT con timestamp.

¿Para qué sirve el salt?
    El salt es un valor aleatorio o único que se agrega al mensaje ANTES
    de cifrarlo. Su función principal es garantizar que dos mensajes
    idénticos produzcan criptogramas completamente distintos.

    Ejemplo sin salt:
        "Hola" → siempre produce el mismo hash/cifrado → vulnerable
    Ejemplo con salt:
        "Hola|20240615120000123456" → hash/cifrado único cada vez → seguro

Formato utilizado:
    mensaje_salteado = "<mensaje_original>|<timestamp_utc>"

    El timestamp tiene formato: YYYYMMDDHHMMSSffffff
    Ej: "Hola Mundo|20240615143022123456"
"""

from datetime import datetime, timezone


def agregar_salt(mensaje: str) -> str:
    """
    Concatena un timestamp UTC al mensaje original como salt.

    El timestamp se obtiene al momento exacto del llamado, por lo que
    cada invocación produce un salt diferente aunque el mensaje sea igual.

    Parámetro:
        mensaje: texto plano original a proteger

    Retorna:
        cadena con formato "mensaje|YYYYMMDDHHMMSSffffff"
    """
    # Formato con microsegundos para máxima unicidad
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S%f")
    mensaje_salteado = f"{mensaje}|{timestamp}"
    return mensaje_salteado


def extraer_mensaje(mensaje_salteado: str) -> str:
    """
    Recupera el mensaje original eliminando el salt (timestamp).

    Usa rsplit con maxsplit=1 para dividir solo por el ÚLTIMO '|',
    así el mensaje original puede contener el carácter '|' sin problemas.

    Parámetro:
        mensaje_salteado: cadena con formato "mensaje|TIMESTAMP"

    Retorna:
        el mensaje original sin el salt
    """
    # rsplit divide desde la derecha → el timestamp siempre es la última parte
    partes = mensaje_salteado.rsplit("|", 1)
    return partes[0]
