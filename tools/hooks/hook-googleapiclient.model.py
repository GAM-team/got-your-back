# SPDX-License-Identifier: Apache-2.0
# Override PyInstaller's default googleapiclient.model hook to avoid bundling the
# large static discovery_cache JSON corpus; package metadata is copied in gyb.spec.

datas: list[tuple[str, str]] = []
