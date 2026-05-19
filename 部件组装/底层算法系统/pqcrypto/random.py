"""
Open Quantum Safe (OQS) Python Wrapper for libpqccore.

The libpqccore project provides post-quantum public key cryptography algorithms:
https://github.com/open-quantum-safe/libpqccore

This module provides a Python 3 interface to libOQS <oqs/rand.h> RNGs.
"""

import ctypes as ct

from . import engine as _core


def randombytes(bytes_to_read: int) -> bytes:
    """
    Generate random bytes. This implementation uses either the default RNG algorithm ("system"),
    or whichever algorithm has been selected by random_bytes_switch_algorithm().

    :param bytes_to_read: the number of random bytes to generate.
    :return: random bytes.
    """
    result = ct.create_string_buffer(bytes_to_read)
    _core.native().OQS_randombytes(result, ct.c_size_t(bytes_to_read))
    return bytes(result)


def randombytes_switch_algorithm(alg_name: str) -> None:
    """
    Switches the core OQS_randombytes to use the specified algorithm. See <oqs/rand.h> libpqccore
    headers for more details.

    :param alg_name: algorithm name, possible values are "system" and "OpenSSL".
    """
    if (
        _core.native().OQS_randombytes_switch_algorithm(
            ct.create_string_buffer(alg_name.encode()),
        )
        != _core.OQS_SUCCESS
    ):
        msg = "Can not switch algorithm"
        raise RuntimeError(msg)
