# Copyright (c) 2026 Adham Momen
# Licensed under the Volatility Software License 1.0:
# https://www.volatilityfoundation.org/license/vsl-v1.0
"""Shared code for the linux.tty_* plugins.

ring, keys, screen, masking and closed work on plain bytes and text and do not
import Volatility, so they can be tested without a memory image. kernel reads the
structures of open terminals and evidence brings the pieces together.
"""
