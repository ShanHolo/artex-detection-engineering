"""Synthetic candidate-building tests. Run alongside ad.py using python3 -B test_ad.py."""
from datetime import timedelta
import unittest

from ad import START, certificates, replication


def at(seconds):
    return START + timedelta(seconds=seconds)


def operation(key='one', start=0, outcome='success'):
    lifecycle = {'start': (at(start), 1), 'accept': (at(start + 1), 2),
                 outcome: (at(start + 12), 3)}
    return 'dc', at(start), at(start + 12), lifecycle, key


def right(second=4, record='40', session='a', all_right=True, host='dc.example'):
    return at(second), host, record, session, all_right


class ReplicationTests(unittest.TestCase):
    def setUp(self):
        self.ops = [operation()]
        self.procs = [('dc', at(2), 22)]
        self.checks = [right()]

    def build(self):
        facts = []
        report = replication(self.ops, self.procs, self.checks, [], facts)
        return facts, report['vm_operation_candidates']

    def test_complete_operation(self):
        facts, groups = self.build()
        self.assertEqual([x['Stage'] for x in facts], ['command', 'process', 'replication'])
        self.assertEqual(len({x['LinkId'] for x in facts}), 1)
        self.assertEqual(len(groups), 1)

    def test_simultaneous_operations(self):
        self.ops.append(operation('two'))
        self.assertEqual(self.build(), ([], []))

    def test_contested_right_after_unique_process(self):
        self.ops.append(operation('two', 3))
        self.assertEqual(self.build(), ([], []))

    def test_multiple_shells(self):
        self.procs.append(('dc', at(3), 23))
        self.assertEqual(self.build(), ([], []))

    def test_wrong_guest(self):
        self.procs = [('other', at(2), 22)]
        self.assertEqual(self.build(), ([], []))

    def test_changes_only(self):
        self.checks = [right(all_right=False)]
        self.assertEqual(self.build(), ([], []))

    def test_right_precedes_shell(self):
        self.checks = [right(second=1)]
        self.assertEqual(self.build(), ([], []))

    def test_failed_operation(self):
        self.ops = [operation(outcome='failure')]
        self.assertEqual(self.build(), ([], []))

    def test_ambiguous_controller_names(self):
        self.checks.append(right(5, '41', host='dc.other'))
        self.assertEqual(self.build(), ([], []))

    def test_two_sessions_one_operation(self):
        self.checks.insert(0, right(5, '41', 'b'))
        facts, groups = self.build()
        self.assertEqual(len(facts), 3)
        self.assertEqual(facts[-1]['RecordId'], 'Security:dc.example:40')
        self.assertEqual(groups[0]['sessions'], 2)
        self.assertEqual(groups[0]['get_changes_all_rows'], 2)


def ticket(second, issuer='authority', serial='001', ok=True):
    return (at(second), 'dc', str(second), issuer, serial, ok, not ok,
            '0x0' if ok else '0xe', '16' if ok else '-')


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.cas = {'ca': {('authority', 5)}}
        self.issues = {('ca', '1', 'svc', '001'): [(at(3), '13'), (at(2), '12')]}

    def build(self, *tickets):
        facts = []
        report = certificates(self.cas, self.issues, tickets, facts)
        return facts, report

    def incomplete(self, *tickets):
        facts, _ = self.build(*tickets)
        self.assertEqual([x['Stage'] for x in facts], ['issued'])

    def test_first_success_after_failure(self):
        facts, report = self.build(ticket(6), ticket(4, ok=False), ticket(5))
        self.assertEqual([x['Stage'] for x in facts], ['issued', 'ticket'])
        self.assertEqual([x['RecordId'] for x in facts], ['Security:ca:12', 'Security:dc:5'])
        self.assertEqual(report[0]['issue_records'], [12, 13])
        self.assertEqual([x['status'] for x in report[0]['linked_4768']], ['0xe', '0x0', '0x0'])

    def test_ticket_precedes_issuance(self):
        self.incomplete(ticket(1))

    def test_failed_ticket(self):
        self.incomplete(ticket(4, ok=False))

    def test_other_issuer(self):
        self.incomplete(ticket(5, issuer='elsewhere'))

    def test_other_serial(self):
        self.incomplete(ticket(5, serial='999'))

    def test_ambiguous_ca(self):
        self.cas['ca'].add(('other', 7))
        with self.assertRaises(ValueError):
            self.build(ticket(3))

    def test_issuer_on_two_hosts(self):
        self.cas['other'] = {('authority', 7)}
        with self.assertRaises(ValueError):
            self.build(ticket(3))

    def test_serial_reused_for_another_request(self):
        self.issues['ca', '2', 'svc', '001'] = [(at(3), '14')]
        with self.assertRaises(ValueError):
            self.build(ticket(4))

    def test_request_has_two_serials(self):
        self.issues['ca', '1', 'svc', '002'] = [(at(3), '14')]
        with self.assertRaises(ValueError):
            self.build(ticket(4))

    def test_issuance_without_ticket(self):
        self.incomplete()


if __name__ == '__main__':
    unittest.main()
