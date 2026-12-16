"""Names and strict outer event-time windows. This is the contract for the five queries."""
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROJECT = HERE.parents[1]
RULES = PROJECT / 'reviews' / '01'
# Signal stream, ordered stages, span (exclusive), title, authorized example.
CATALOG = {
    '003': ('guest', ['accepted', 'shell', 'failure'], '3h',
            'Azure Run Command Failure After a Guest Shell Started',
            'Approved maintenance with a timeout after process creation'),
    '004': ('portal', ['write', 'post', 'shell'], '5m',
            'IIS Upload Write and Handler POST Followed by a Worker Shell',
            'An approved diagnostic handler starting a support tool'),
    '005': ('directory', ['process', 'connect', 'logon', 'denied'], '1m',
            'Endpoint Process and Network Logon Before a Failed Replication Right Check',
            'An authorized directory permission test from a staging directory'),
    '006': ('certificate', ['process', 'connect', 'receipt', 'issued'], '1m',
            'Endpoint Connection Before Certificate Receipt and Issuance',
            'An approved service enrollment using a helper from a staging directory'),
    '007': ('identity', ['signin', 'start', 'shell'], '5m',
            'Entra Service Principal Sign-in Before Run Command Start and Guest Execution',
            'An approved deployment using a service principal'),
}


def span(spec):
    return int(spec[:-1]) * {'m': 60000, 'h': 3600000}[spec[-1]]
