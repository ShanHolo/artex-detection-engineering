"""Synthetic tests of COR-019 source binding and web counting controls."""
from datetime import timedelta
import unittest
from unittest.mock import patch
from uuid import UUID

from cloud import START, WINDOW, passwords, uses
from web import traced


class ApplicationTests(unittest.TestCase):
    def setUp(self):
        self.key = tuple(str(UUID(int=i)) for i in range(1,5))
        tenant, app, principal, credential = self.key
        self.other = str(UUID(int=20))
        self.ts = START + timedelta(seconds=90)
        self.row = dict(AADTenantId=tenant, AppId=app, ServicePrincipalId=principal,
                        ServicePrincipalCredentialKeyId=credential, ResultType='0',
                        ClientCredentialType='clientSecret', Id=str(UUID(int=7)),
                        CreatedDateTime=self.ts.isoformat(),
                        TimeGenerated=(self.ts+timedelta(seconds=150)).isoformat())

    def seen(self, *rows):
        with patch("cloud.rows",return_value=rows):
            found, missing = uses(None,{self.key:(START,)})
            return found.get(self.key,[]), missing

    def test_exact_key_and_event_clock(self):
        events, missing = self.seen(self.row)
        self.assertEqual((len(events),events[0][0],missing), (1,self.ts,0))

    def test_cross_scope_and_wrong_credential(self):
        for field in ("AADTenantId","AppId","ServicePrincipalId","ServicePrincipalCredentialKeyId"):
            with self.subTest(field=field):
                self.assertEqual(self.seen(dict(self.row, **{field:self.other})), ([],0))

    def test_missing_credential(self):
        self.assertEqual(self.seen(dict(self.row,ServicePrincipalCredentialKeyId=None)),([],1))

    def test_failure_and_other_credential_types(self):
        self.assertEqual(self.seen(dict(self.row,ResultType='50126'),
                                   dict(self.row,ClientCredentialType='certificate')), ([],0))

    def test_outside_window(self):
        for t in (START, START + WINDOW, START + WINDOW + timedelta(seconds=1)):
            self.assertEqual(self.seen(dict(self.row,CreatedDateTime=t.isoformat())),([],0))

    def test_repeat(self):
        self.assertEqual(len(self.seen(self.row,self.row)[0]),1)

    def test_duplicate_id_conflict(self):
        with self.assertRaises(ValueError):
            self.seen(self.row,dict(self.row,TimeGenerated=self.ts.isoformat()))

    def test_delta(self):
        old = [f"[KeyIdentifier={self.key[-1]},KeyType=Password,KeyUsage=Verify]"]
        new = [f"[KeyIdentifier={self.other},KeyType=Password,KeyUsage=Verify]"]
        self.assertEqual(passwords(new+old)-passwords(old),{self.other})

    def test_missing_key_description(self):
        with self.assertRaises(ValueError):
            passwords(None)


class PortalTests(unittest.TestCase):
    def test_no_read(self):
        self.assertEqual(traced([], 'TransactionId'), {})

    def test_two_reads(self):
        self.assertEqual(len(traced([dict(id='A'),dict(id='B')], 'id')), 2)

    def test_ambiguous_transaction(self):
        with self.assertRaises(ValueError):
            traced([dict(id='A'),dict(id='a')], 'id')


if __name__ == '__main__':
    unittest.main()
