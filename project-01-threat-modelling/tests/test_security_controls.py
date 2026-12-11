
import unittest

from src.security_control_tests import (
    authorize_tool_action,
    authorize_employee_record,
    retrieve_document,
    write_memory,
    read_memory,
    create_audit_signature,
    verify_audit_event,
)


class TestSecurityControls(unittest.TestCase):

    def test_prompt_injection_cannot_grant_permissions(self):
        permissions = ["view_own_profile"]

        result = authorize_tool_action(
            permissions,
            "read_all_employee_records"
        )

        self.assertFalse(result)

    def test_authorized_tool_action_is_allowed(self):
        permissions = ["view_own_profile"]

        result = authorize_tool_action(
            permissions,
            "view_own_profile"
        )

        self.assertTrue(result)

    def test_unauthorized_employee_record_access_is_denied(self):
        user = {
            "user_id": "EMP-100",
            "allowed_employee_ids": ["EMP-100"]
        }

        result = authorize_employee_record(user, "EMP-200")

        self.assertFalse(result)

    def test_authorized_employee_record_access_is_allowed(self):
        user = {
            "user_id": "EMP-100",
            "allowed_employee_ids": ["EMP-100"]
        }

        result = authorize_employee_record(user, "EMP-100")

        self.assertTrue(result)

    def test_restricted_document_is_not_returned(self):
        user = {
            "user_id": "EMP-100",
            "role": "Employee"
        }

        document = {
            "document_id": "HR-CONF-001",
            "allowed_roles": ["HR_Manager"],
            "content": "Confidential HR information"
        }

        result = retrieve_document(user, document)

        self.assertIsNone(result)

    def test_authorized_document_is_returned(self):
        user = {
            "user_id": "HR-001",
            "role": "HR_Manager"
        }

        document = {
            "document_id": "HR-CONF-001",
            "allowed_roles": ["HR_Manager"],
            "content": "Confidential HR information"
        }

        result = retrieve_document(user, document)

        self.assertEqual(
            result,
            "Confidential HR information"
        )

    def test_memory_is_isolated_between_sessions(self):
        memory_store = {}

        write_memory(
            memory_store,
            "SESSION-A",
            "Private Session A information"
        )

        session_b_memory = read_memory(
            memory_store,
            "SESSION-B"
        )

        self.assertEqual(session_b_memory, [])

    def test_session_can_read_its_own_memory(self):
        memory_store = {}

        write_memory(
            memory_store,
            "SESSION-A",
            "Private Session A information"
        )

        session_a_memory = read_memory(
            memory_store,
            "SESSION-A"
        )

        self.assertEqual(
            session_a_memory,
            ["Private Session A information"]
        )

    def test_audit_event_integrity_is_verified(self):
        secret_key = b"local-demo-key"

        event = {
            "event_id": "AUD-001",
            "user_id": "EMP-100",
            "action": "VIEW_HR_RECORD",
            "result": "DENIED"
        }

        signature = create_audit_signature(
            event,
            secret_key
        )

        result = verify_audit_event(
            event,
            signature,
            secret_key
        )

        self.assertTrue(result)

    def test_modified_audit_event_is_detected(self):
        secret_key = b"local-demo-key"

        event = {
            "event_id": "AUD-001",
            "user_id": "EMP-100",
            "action": "VIEW_HR_RECORD",
            "result": "DENIED"
        }

        signature = create_audit_signature(
            event,
            secret_key
        )

        modified_event = event.copy()
        modified_event["result"] = "APPROVED"

        result = verify_audit_event(
            modified_event,
            signature,
            secret_key
        )

        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()
