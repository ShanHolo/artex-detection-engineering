"""Negative controls for the local Sigma profile and its generated queries."""
from copy import deepcopy
from pathlib import Path
import unittest

import yaml
import render


class Review05(unittest.TestCase):
    def setUp(self):
        self.rules = {n:(render.REPO/'reviews/05'/('AOF-COR-'+n)) for n in render.PROFILE}

    def test_round_trip(self):
        for number, directory in self.rules.items():
            raw = (directory/'sigma.yml').read_bytes()
            profile = render.read_rule(number, raw)
            for name, result in render.render(number, *profile):
                with self.subTest(rule=number, query=name):
                    self.assertEqual(result.encode(),(directory/name).read_bytes())

    def test_changed_semantics(self):
        for number, directory in self.rules.items():
            raw = (directory/'sigma.yml').read_bytes()
            docs = list(yaml.safe_load_all(raw))
            for mutation in ('order','timespan','duplicate','missing_scope','condition','extra_filter',
                             'unknown_source','other_stream','unknown_stage','instead_of_temporal',
                             'selector_action','correlation_filter','correlation_action'):
                changed = deepcopy(docs)
                corr = changed[-1]['correlation']
                first = changed[0]['detection']
                if mutation == 'order':
                    corr['rules'].reverse()
                elif mutation == 'timespan':
                    corr['timespan']='1s'
                elif mutation == 'duplicate':
                    corr['rules'][-1]=corr['rules'][0]
                elif mutation == 'missing_scope':
                    corr['group-by'].remove('Scope')
                elif mutation == 'condition':
                    first['condition']='not selection'
                elif mutation == 'extra_filter':
                    first['selection']['Tenant']='other'
                elif mutation == 'unknown_source':
                    changed[0]['logsource']['service']='other'
                elif mutation == 'other_stream':
                    first['selection']['Stream']='other'
                elif mutation == 'unknown_stage':
                    first['selection']['Stage']='other'
                elif mutation == 'selector_action':
                    changed[0]['action']='global'
                elif mutation == 'correlation_filter':
                    changed[-1]['filter']={'rules':['another']}
                elif mutation == 'correlation_action':
                    changed[-1]['action']='reset'
                else:
                    corr['type']='event_count'
                with self.subTest(rule=number, mutation=mutation):
                    with self.assertRaises(ValueError):
                        render.read_rule(number, yaml.safe_dump_all(changed))

    def test_duplicate_keys(self):
        for number, directory in self.rules.items():
            text = (directory/'sigma.yml').read_text()
            with self.subTest(rule=number):
                with self.assertRaisesRegex(ValueError,'Duplicate YAML key'):
                    render.read_rule(number, 'title: duplicate\n'+text)


if __name__ == '__main__':
    unittest.main()
