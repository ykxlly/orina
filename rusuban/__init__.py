"""Orina: a security agent that never acts without approval.

Watches SSH authentication logs and local state read-only, records
every judgment in a tamper-evident ledger, and executes a response
(including a notification send) only after the operator approves
that specific action.
"""
from . import (approval_cards, feedback, gate, guardian, identity, ledger,  # noqa: F401
               orina_dashboard, orina_drill, orina_export,
               orina_incident_drill, orina_metrics, orina_notify,
               orina_partner_kit, orina_patrol, orina_restore_record,
               orina_revocation, orina_weekly, policy, self_audit)

__version__ = "0.1.0"
