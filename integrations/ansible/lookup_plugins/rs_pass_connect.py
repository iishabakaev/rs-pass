# SPDX-License-Identifier: MPL-2.0
"""Read a field from rs-pass connect on the Ansible controller."""

from os import environ

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase


DOCUMENTATION = r"""
name: rs_pass_connect
short_description: Read one stored field from rs-pass connect
description:
  - Read through the rs-pass Python SDK on the controller over verified HTTPS.
  - Set RV(RS_PASS_CONNECT_ENDPOINT) and RV(RS_PASS_CONNECT_TOKEN) in the controller environment.
  - For a private CA, set RV(RS_PASS_CONNECT_CA_FILE) to the PEM file path.
  - Only RV(RS_PASS_CONNECT_ALLOW_HTTP=true) opts into plaintext HTTP.
options:
  _terms:
    description: Exactly three literal strings in order (vault, item, field).
    required: true
    type: list
    elements: str
notes:
  - Add the checkout's sdk/python directory to the controller's PYTHONPATH.
  - Use no_log and disable diff output when a task consumes the field value.
"""

EXAMPLES = r"""
- name: Write the credential
  ansible.builtin.copy:
    content: "{{ lookup('rs_pass_connect', app_vault_id, app_item_id, 'password') }}"
    dest: /etc/my-app/password
    mode: '0600'
  no_log: true
  diff: false
"""

RETURN = r"""
_raw:
  description: The exact stored string in a one-element lookup result list.
  type: list
  elements: str
"""


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        if len(terms) != 3 or not all(isinstance(term, str) for term in terms):
            raise AnsibleError("rs_pass_connect requires vault, item and field strings")
        if kwargs:
            raise AnsibleError("rs_pass_connect does not accept lookup keyword options")

        try:
            import rspass
        except ImportError:
            raise AnsibleError(
                "rs_pass_connect requires sdk/python in PYTHONPATH"
            ) from None

        allow_http = environ.get("RS_PASS_CONNECT_ALLOW_HTTP", "false")
        if allow_http not in ("true", "false"):
            raise AnsibleError("invalid RS_PASS_CONNECT_ALLOW_HTTP setting")

        try:
            with rspass.Client(
                environ.get("RS_PASS_CONNECT_ENDPOINT", ""),
                environ.get("RS_PASS_CONNECT_TOKEN", ""),
                ca_file=environ.get("RS_PASS_CONNECT_CA_FILE") or None,
                allow_http=allow_http == "true",
            ) as client:
                return [client.read(*terms)]
        except rspass.Error as error:
            message = str(error)
        raise AnsibleError(message)
