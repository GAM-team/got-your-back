# SPDX-License-Identifier: Apache-2.0
# Override PyInstaller's default httplib2 hook: GYB bundles its own minimal cacerts.pem.

datas: list[tuple[str, str]] = []
