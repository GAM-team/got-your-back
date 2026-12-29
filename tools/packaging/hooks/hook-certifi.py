# SPDX-License-Identifier: Apache-2.0
# Override PyInstaller's default certifi hook: GYB bundles its own minimal cacerts.pem.

datas: list[tuple[str, str]] = []
