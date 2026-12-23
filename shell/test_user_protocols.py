#!/usr/bin/env python3
# 使用隔离配置验证用户协议授权和实际订阅内容。
import itertools
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit

REPO = Path(__file__).resolve().parents[1]
SOURCE = (REPO / 'install.sh').read_text()
DEFINITIONS = {
    1: ('02_VLESS_TCP_inbounds.json', 0, 'VLESS_TCP/TLS_Vision'),
    2: ('07_VLESS_vision_reality_inbounds.json', 1, 'vless_reality_vision'),
    3: ('12_VLESS_XHTTP_inbounds.json', 0, 'VLESS_Reality_XHTTP'),
}
COMBINATIONS = [list(items) for count in (1, 2, 3)
                for items in itertools.combinations((1, 2, 3), count)]
OWNER = '00000000-0000-4000-8000-000000000001'
TARGET = '00000000-0000-4000-8000-000000000002'
OTHER = '00000000-0000-4000-8000-000000000003'


def extract_function(name):
    matches = list(re.finditer(r'^([A-Za-z_]\w*)\(\) \{$', SOURCE, re.MULTILINE))
    for index, match in enumerate(matches):
        if match.group(1) == name:
            boundary = matches[index + 1].start() if index + 1 < len(matches) else len(SOURCE)
            end = SOURCE.rfind('\n}', match.start(), boundary)
            return SOURCE[match.start():end + 2]
    raise AssertionError(f'Missing function: {name}')


FUNCTIONS = '\n\n'.join(extract_function(name) for name in (
    'resolveScriptPath', 'ensureVasmaShortcut', 'aliasInstall', 'updateV2RayAgent',
    'precheckCoreBinary', 'upgradeCoreSafely', 'systemDoctor',
    'createV2RayAgentBackup', 'restoreV2RayAgentBackup',
    'xrayRoutingMigrateLegacyInbounds',
    'restoreAccountFiles', 'readAccountUsers',
    'userPrefixStoreFile', 'readUserPrefixMap', 'formatUserDisplayName', 'setUserPrefix',
    'userSuspendedStoreFile', 'readUserSuspendedMap', 'writeUserSuspendedEntry', 'deleteUserSuspendedEntry',
    'accountUserKey', 'accountUserMatches', 'collectAccountUsers',
    'selectAccountUser', 'customUUID', 'customUserEmail',
    'collectInstalledUserProtocols', 'collectProtocolUserIdentities', 'collectAllManagedUsers',
    'readUserProtocols', 'selectUserProtocols', 'setUserProtocols',
    'refreshUserSubscriptions', 'addProtocolUsers',
    'manageUserProtocols', 'manageUserPrefix',
    'suspendUser', 'resumeUser', 'manageUserSuspension',
    'xrayStatsApiConfigFile', 'xrayPolicyConfigFile', 'getXrayStatsApiAddress',
    'userTrafficStoreFile', 'readUserTrafficStore', 'writeUserTrafficStore',
    'installTrafficStatsCron', 'removeTrafficStatsCron',
    'syncXrayUserTrafficStats', 'resetAllUserTrafficStats',
    'enableXrayTrafficStats', 'disableXrayTrafficStats',
    'queryXrayUserTrafficStats', 'viewXrayUserTrafficStats',
    'viewXrayTrafficByMonth', 'viewXrayTrafficByDay', 'manageUserTrafficStats',
    'viewUserProtocols', 'addUser', 'removeUser',
    'defaultBase64Code', 'getRealitySubscriptionPort', 'showAccounts',
    'initXrayClients', 'initSingBoxClients',
))


class UserProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='v2ray-agent-users-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.conf = self.root / 'conf'
        self.conf.mkdir()
        self.validator = self.root / 'xray'
        self.validator.write_text('#!/bin/bash\nexit "${TEST_CHECK_FAIL:-0}"\n')
        self.validator.chmod(0o755)
        self.helpers = self.root / 'functions.sh'
        self.helpers.write_text(FUNCTIONS)
        self.reset_configs()

    def reset_configs(self):
        for choice, (filename, index, suffix) in DEFINITIONS.items():
            client = {'id': OWNER, 'email': f'owner-{suffix}', 'level': 5}
            if choice != 3:
                client['flow'] = 'xtls-rprx-vision'
            inbound = {'protocol': 'vless', 'port': {1: 443, 2: 11921, 3: 15107}[choice],
                       'tag': f'node-{choice}', 'settings': {'clients': [client], 'decryption': 'none'},
                       'streamSettings': {'network': 'xhttp' if choice == 3 else 'tcp',
                                          'security': 'tls' if choice == 1 else 'reality'}}
            inbounds = [inbound]
            if index == 1:
                inbounds.insert(0, {'protocol': 'dokodemo-door', 'port': 11921,
                                   'settings': {'address': '127.0.0.1', 'port': 45987}})
            (self.conf / filename).write_text(json.dumps({'inbounds': inbounds, 'unchanged': choice}))
        self.original = self.snapshot()

    def snapshot(self):
        return {file.name: file.read_bytes() for file in self.conf.glob('*.json')}

    def run_shell(self, body, stdin='', env=None, expected=0):
        setup = f'''
source {shlex.quote(str(self.helpers))}
configPath={shlex.quote(str(self.conf) + '/')}
ctlPath={shlex.quote(str(self.validator))}
userPrefixStorePath={shlex.quote(str(self.root / 'user_prefixes.json'))}
userSuspendedStorePath={shlex.quote(str(self.root / 'user_suspended.json'))}
userTrafficStorePath={shlex.quote(str(self.root / 'user_traffic.json'))}
installTrafficStatsCron() {{ :; }}
removeTrafficStatsCron() {{ :; }}
singBoxConfigPath="${{TEST_SINGBOX_CONFIG:-}}"
configPath="${{TEST_CONFIG_PATH:-$configPath}}"
coreInstallType="${{TEST_CORE_TYPE:-1}}"
currentInstallProtocolType=,0,7,12,
currentHost=node.example.test
currentDefaultPort=443
currentPath=test
currentCDNAddress=node.example.test
xrayVLESSRealityVisionPort=11921
xrayVLESSRealityXHTTPort=15107
xrayVLESSRealityServerName=target.example.test
xrayVLESSRealityXHTTPServerName=target.example.test
currentRealityPublicKey=test-key
currentRealityXHTTPPublicKey=test-key
currentRealityMldsa65Verify=
subscribePort=
reloadCount=0
echoContent() {{ printf '%b\\n' "$2"; }}
reloadCore() {{
    reloadCount=$((reloadCount + 1))
    if [[ "${{TEST_RELOAD_FAIL:-}}" == first && "${{reloadCount}}" == 1 ]]; then return 1; fi
    return 0
}}
readInstallType() {{ :; }}
readInstallProtocolType() {{ :; }}
readConfigHostPathUUID() {{ :; }}
readSingBoxConfig() {{ :; }}
readNginxSubscribe() {{ :; }}
manageAccount() {{ :; }}
getPublicIP() {{ printf '%s\\n' 192.0.2.10; }}
'''
        result = subprocess.run(['bash', '-o', 'pipefail', '-c', setup + '\n' + body],
                                input=stdin, text=True, capture_output=True,
                                env=dict(os.environ, **(env or {})), timeout=45)
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def apply(self, choices, user=TARGET, name='alice'):
        return self.run_shell(f'setUserProtocols {user} {shlex.quote(name)} {shlex.quote(json.dumps(choices))}')

    def assert_membership(self, user, choices):
        for choice, (filename, index, _) in DEFINITIONS.items():
            clients = json.loads((self.conf / filename).read_text())['inbounds'][index]['settings']['clients']
            found = [client for client in clients if client['id'] == user]
            self.assertEqual(len(found), int(choice in choices))
            for client in found:
                self.assertEqual(client.get('flow', ''), '' if choice == 3 else 'xtls-rprx-vision')

    def assert_owner_unchanged(self):
        for filename, before in self.original.items():
            original = json.loads(before)
            after = json.loads((self.conf / filename).read_text())
            for original_inbound, actual_inbound in zip(original['inbounds'], after['inbounds']):
                clients = actual_inbound.get('settings', {}).get('clients')
                if clients is not None:
                    actual_inbound['settings']['clients'] = [client for client in clients if client['id'] == OWNER]
            self.assertEqual(after, original)

    def subscription_protocols(self, user_key='alice'):
        output = self.root / 'subscriptions'
        if output.exists():
            for file in output.glob('*/*'):
                file.unlink()
        self.run_shell(f'showAccounts 1 {user_key} {shlex.quote(str(output))}')
        lines = (output / 'default' / user_key).read_text().splitlines()
        choices = []
        for line in lines:
            uri = urlsplit(line)
            args = parse_qs(uri.query)
            self.assertEqual(uri.username, TARGET)
            choice = 3 if args['type'] == ['xhttp'] else (1 if args['security'] == ['tls'] else 2)
            choices.append(choice)
        clash = (output / 'clashMeta' / user_key).read_text()
        self.assertEqual(clash.count('  - name:'), len(choices))
        self.assertNotIn(OWNER, clash)
        return sorted(choices)

    def test_all_seven_combinations_and_real_subscriptions(self):
        for choices in COMBINATIONS:
            with self.subTest(choices=choices):
                self.apply(choices)
                self.assert_membership(TARGET, choices)
                self.assert_owner_unchanged()
                self.assertEqual(self.subscription_protocols(), choices)

    def test_all_49_authorization_transitions(self):
        for before in COMBINATIONS:
            for after in COMBINATIONS:
                with self.subTest(before=before, after=after):
                    self.apply(before)
                    self.apply(after)
                    self.assert_membership(TARGET, after)
                    self.assert_owner_unchanged()

    def test_interleaved_users_do_not_regrant_protocols(self):
        self.apply([3])
        self.apply([1, 2], OTHER, 'bob')
        self.apply([2], TARGET)
        self.assert_membership(TARGET, [2])
        self.assert_membership(OTHER, [1, 2])
        self.assert_owner_unchanged()

    def test_add_menu_uses_selection_without_shared_clients(self):
        self.run_shell(f'addUser', f'1\n{TARGET}\nalice\n3\n')
        self.assert_membership(TARGET, [3])
        self.assert_owner_unchanged()
        self.run_shell(f'addUser', f'1\n{OTHER}\nbob\n1,2\n')
        self.assert_membership(TARGET, [3])
        self.assert_membership(OTHER, [1, 2])

    def test_batch_add_refreshes_each_committed_user_before_next_prompt(self):
        marker = self.root / 'refreshed'
        body = f'''
subscribePort=8443
subscribe() {{ printf '%s\\n' refreshed >> {shlex.quote(str(marker))}; }}
addUser
'''
        self.run_shell(body, f'2\n{TARGET}\nalice\n3\n{OTHER}\nbob\n4\n', expected=1)
        self.assert_membership(TARGET, [3])
        self.assert_membership(OTHER, [])
        self.assertEqual(marker.read_text().splitlines(), ['refreshed'])

    def test_change_menu_preserves_uuid_and_subscription_key(self):
        self.apply([3])
        self.run_shell('manageUserProtocols', '1\n1,2\n')
        self.assert_membership(TARGET, [1, 2])
        self.assertEqual(self.subscription_protocols(), [1, 2])

    def test_delete_xhttp_only_user_by_uuid(self):
        self.apply([3])
        self.run_shell('removeUser', '1\n')
        self.assert_membership(TARGET, [])
        self.assert_owner_unchanged()

    def test_user_collection_and_duplicate_checks_include_xhttp_only(self):
        self.apply([3])
        users = json.loads(self.run_shell('collectProtocolUserIdentities').stdout)
        self.assertIn({'id': TARGET, 'key': 'alice'},
                      [{key: user[key] for key in ('id', 'key')} for user in users])
        before = self.snapshot()
        self.assertIn('UUID不可重复', self.run_shell('customUUID', TARGET + '\n').stdout)
        self.assertIn('用户名不可重复', self.run_shell('customUserEmail', 'alice\n').stdout)
        self.assertEqual(before, self.snapshot())

    def test_invalid_and_uninstalled_choices_leave_configs_unchanged(self):
        before = self.snapshot()
        for selection in ('0', '4', '1,', '1;3', '1,,3'):
            with self.subTest(selection=selection):
                self.run_shell('selectUserProtocols', selection + '\n', expected=1)
                self.assertEqual(before, self.snapshot())
        (self.conf / DEFINITIONS[2][0]).unlink()
        self.run_shell('selectUserProtocols', '3\n', expected=1)

    def test_selection_defaults_and_duplicates(self):
        result = self.run_shell('selectUserProtocols >/dev/null; printf "%s" "$selectedUserProtocols"', '\n')
        self.assertEqual(json.loads(result.stdout), [1, 2, 3])
        result = self.run_shell('selectUserProtocols "[3]" >/dev/null; printf "%s" "$selectedUserProtocols"', '\n')
        self.assertEqual(json.loads(result.stdout), [3])
        result = self.run_shell('selectUserProtocols >/dev/null; printf "%s" "$selectedUserProtocols"', '3,1,3\n')
        self.assertEqual(json.loads(result.stdout), [1, 3])

    def test_config_check_failure_restores_exact_files(self):
        before = self.snapshot()
        self.run_shell(f"setUserProtocols {TARGET} alice '[1,3]'",
                       env={'TEST_CHECK_FAIL': '1'}, expected=1)
        self.assertEqual(before, self.snapshot())

    def test_reload_failure_restores_exact_files(self):
        before = self.snapshot()
        self.run_shell(f"setUserProtocols {TARGET} alice '[2,3]'",
                       env={'TEST_RELOAD_FAIL': 'first'}, expected=1)
        self.assertEqual(before, self.snapshot())

    def test_existing_selected_client_metadata_is_preserved(self):
        self.apply([3])
        path = self.conf / DEFINITIONS[3][0]
        data = json.loads(path.read_text())
        data['inbounds'][0]['settings']['clients'][-1]['level'] = 8
        path.write_text(json.dumps(data))
        self.apply([1, 3])
        data = json.loads(path.read_text())
        self.assertEqual(data['inbounds'][0]['settings']['clients'][-1]['level'], 8)

    def add_xray(self, filename, protocol='vless', network='ws', security='tls', empty=False):
        identity = 'password' if protocol == 'trojan' else 'id'
        client = {identity: OWNER, 'email': 'owner-' + filename.removesuffix('_inbounds.json')}
        if protocol == 'vless' and network == 'tcp':
            client['flow'] = 'xtls-rprx-vision'
        data = {'inbounds': [{'protocol': protocol, 'tag': filename, 'port': 12345,
                             'settings': {'clients': [] if empty else [client]},
                             'streamSettings': {'network': network, 'security': security}}]}
        (self.conf / filename).write_text(json.dumps(data))

    def catalog(self, env=None):
        return json.loads(self.run_shell('collectInstalledUserProtocols', env=env).stdout)

    def assert_catalog_membership(self, choices, env=None, user=TARGET):
        for entry in self.catalog(env):
            value = json.loads(Path(entry['file']).read_text())
            for component in entry['path']:
                value = value[component]
            clients = [client for client in value if client[entry['identity']] == user]
            self.assertEqual(len(clients), int(entry['choice'] in choices), entry)

    def singbox(self):
        base = self.root / 'sing-box'
        conf = base / 'conf' / 'config'
        conf.mkdir(parents=True)
        validator = base / 'sing-box'
        validator.write_text('#!/bin/bash\nexit "${TEST_SINGBOX_FAIL:-0}"\n')
        validator.chmod(0o755)
        return conf, {'TEST_SINGBOX_CONFIG': str(conf) + '/'}

    def add_singbox(self, conf, filename, protocol, empty=False, network=None):
        identity = 'uuid' if protocol in ('vless', 'vmess', 'tuic') else 'password'
        name = 'username' if protocol == 'naive' else 'name'
        client = {identity: OWNER, name: 'owner-' + protocol}
        if protocol == 'tuic':
            client['password'] = OWNER
        if protocol == 'vless' and network is None:
            client['flow'] = 'xtls-rprx-vision'
        inbound = {'type': protocol, 'users': [] if empty else [client],
                   'tls': {'enabled': True}, 'listen_port': 14443}
        if network is not None:
            inbound['transport'] = {'type': network}
        (conf / filename).write_text(json.dumps({'inbounds': [inbound]}))

    def test_catalog_follows_installed_files_and_renumbers(self):
        self.assertEqual(len(self.catalog()), 3)
        self.add_xray('03_VLESS_WS_inbounds.json')
        entries = self.catalog()
        self.assertEqual(len(entries), 4)
        ws = entries[1]
        self.assertEqual(Path(ws['file']).name, '03_VLESS_WS_inbounds.json')
        self.assertEqual(ws['choice'], 2)
        (self.conf / DEFINITIONS[2][0]).unlink()
        entries = self.catalog()
        self.assertEqual([entry['choice'] for entry in entries], [1, 2, 3])
        self.assertEqual(Path(entries[1]['file']).name, '03_VLESS_WS_inbounds.json')

    def test_more_than_nine_installed_protocols_can_be_combined(self):
        for number in range(15, 24):
            self.add_xray(f'{number}_VLESS_WS_inbounds.json')
        self.assertEqual(len(self.catalog()), 12)
        body = f'selectUserProtocols >/dev/null && setUserProtocols {TARGET} alice "$selectedUserProtocols"'
        self.run_shell(body, '1,10,12\n')
        self.assert_catalog_membership([1, 10, 12])

    def test_fresh_xray_install_discovers_every_selected_protocol(self):
        definitions = '\n\n'.join(extract_function(name) for name in (
            'normalizeXrayInstallSelection', 'buildXrayXHTTPTLSConfig',
            'buildVLESSXHTTPTLSURI', 'buildMihomoXHTTPTLSNode',
            'uniqueCDNAddresses', 'listXHTTPTLSEndpoints', 'buildXHTTPTLSNodeName',
            'isValidXHTTPTLSPort', 'initXrayXHTTPTLSPort', 'initXrayConfig', 'showAccounts'))
        definitions = definitions.replace('/etc/v2ray-agent/xray/conf', str(self.conf))
        definitions = definitions.replace('/etc/v2ray-agent/cdn', str(self.root / 'cdn'))
        with self.helpers.open('a') as helper:
            helper.write('\n' + definitions + '\n')
        for selection, expected in (
                ('0,7,12,14', ['VLESS TCP', 'VLESS vision reality', 'VLESS XHTTP', 'VLESS XHTTP TLS']),
                ('14', ['VLESS XHTTP TLS'])):
            with self.subTest(selection=selection):
                for file in self.conf.glob('*.json'):
                    file.unlink()
                install_cwd = self.root / ('install-' + selection.replace(',', '-'))
                install_cwd.mkdir()
                body = f"""
cd {shlex.quote(str(install_cwd))}
configPath=
currentUUID={OWNER}
currentClients='[{{"id":"{OWNER}","email":"owner-VLESS_TCP/TLS_Vision"}}]'
lastInstallationConfig=true
selectCustomInstallType=$(normalizeXrayInstallSelection {shlex.quote(selection)})
domain=node.example.test
port=443
customPath=test
xrayVLESSXHTTPTLSPort=24445
addXrayOutbound() {{ :; }}
removeXrayOutbound() {{ :; }}
initXrayXHTTPort() {{ xHTTPort=24444; }}
initXrayRealityPort() {{ realityPort=24443; }}
initRealityClientServersName() {{ realityServerName=target.example.test; realityDomainPort=443; }}
initRealityKey() {{ realityPrivateKey=test-private; realityPublicKey=test-public; }}
initRealityMldsa65() {{ realityMldsa65Seed=; realityMldsa65Verify=; }}
checkPort() {{ return 0; }}
allowPort() {{ :; }}
installSniffing() {{ configPath={shlex.quote(str(self.conf) + '/')}; }}
initXrayConfig custom 9 > install.log
collectInstalledUserProtocols
"""
                entries = json.loads(self.run_shell(body).stdout)
                self.assertEqual([entry['label'] for entry in entries], expected)
                self.assertFalse((install_cwd / '14_VLESS_XHTTP_TLS_inbounds.json').exists())
                tls = json.loads((self.conf / '14_VLESS_XHTTP_TLS_inbounds.json').read_text())
                self.assertEqual(tls['inbounds'][1]['port'], 24445)
                self.assertEqual(tls['inbounds'][0]['settings']['clients'][0]['id'], OWNER)
                self.assertEqual(tls['inbounds'][0]['streamSettings']['security'], 'tls')
                # 安装后默认开启流量统计配置（01_stats_api.json + 12_policy.json）
                stats_api = json.loads((self.conf / '01_stats_api.json').read_text())
                self.assertEqual(stats_api['api']['listen'], '127.0.0.1:10085')
                self.assertEqual(stats_api['api']['services'], ['StatsService'])
                policy = json.loads((self.conf / '12_policy.json').read_text())
                self.assertTrue(policy['policy']['levels']['0']['statsUserUplink'])
                self.assertTrue(policy['policy']['levels']['0']['statsUserDownlink'])
                self.apply([entry['choice'] for entry in entries])
                self.assert_catalog_membership([entry['choice'] for entry in entries])
                output = install_cwd / 'subscription'
                self.run_shell(f"""
currentInstallProtocolType=$(normalizeXrayInstallSelection {shlex.quote(selection)})
xrayVLESSXHTTPTLSPort=24445
showAccounts 1 alice {shlex.quote(str(output))}
""")
                uris = (output / 'default' / 'alice').read_text().splitlines()
                self.assertEqual(len(uris), len(expected))
                tls_uri = next(urlsplit(uri) for uri in uris if urlsplit(uri).port == 24445)
                self.assertEqual(tls_uri.username, TARGET)
                args = parse_qs(tls_uri.query)
                self.assertEqual(args['security'], ['tls'])
                self.assertEqual(args['type'], ['xhttp'])
                self.assertEqual(args['sni'], ['node.example.test'])
                self.assertEqual(args['path'], ['/testxHTTP'])
                clash = (output / 'clashMeta' / 'alice').read_text()
                self.assertIn('alice-VLESS_XHTTP_TLS', clash)
                self.assertIn('port: 24445', clash)

    def test_original_xray_families_use_correct_credentials(self):
        for filename, protocol, network, security in (
                ('03_VLESS_WS_inbounds.json', 'vless', 'ws', 'tls'),
                ('04_trojan_gRPC_inbounds.json', 'trojan', 'grpc', 'tls'),
                ('04_trojan_TCP_inbounds.json', 'trojan', 'tcp', 'tls'),
                ('05_VMess_WS_inbounds.json', 'vmess', 'ws', 'tls'),
                ('06_VLESS_gRPC_inbounds.json', 'vless', 'grpc', 'tls'),
                ('08_VLESS_vision_gRPC_inbounds.json', 'vless', 'grpc', 'reality'),
                ('11_VMess_HTTPUpgrade_inbounds.json', 'vmess', 'httpupgrade', 'tls'),
                ('14_VLESS_XHTTP_TLS_inbounds.json', 'vless', 'xhttp', 'tls')):
            self.add_xray(filename, protocol, network, security, empty=True)
        choices = [entry['choice'] for entry in self.catalog()]
        self.apply(choices)
        self.assert_catalog_membership(choices)
        for entry in self.catalog():
            value = json.loads(Path(entry['file']).read_text())
            for component in entry['path']:
                value = value[component]
            client = next(client for client in value if client[entry['identity']] == TARGET)
            if 'trojan' in entry['file']:
                self.assertEqual(client['password'], TARGET)
                self.assertNotIn('id', client)
            if 'VMess' in entry['file']:
                self.assertEqual(client['alterId'], 0)
            if 'gRPC' in entry['file'] or 'XHTTP' in entry['file']:
                self.assertNotIn('flow', client)

    def test_empty_tcp_vision_inbound_still_appears(self):
        for filename, index, _ in DEFINITIONS.values():
            path = self.conf / filename
            data = json.loads(path.read_text())
            data['inbounds'][index]['settings']['clients'] = []
            path.write_text(json.dumps(data))
        self.assertEqual(len(self.catalog()), 3)
        self.apply([1, 2, 3])
        self.assert_membership(TARGET, [1, 2, 3])

    def test_multiple_user_inbounds_in_one_file_are_independent(self):
        path = self.conf / DEFINITIONS[1][0]
        data = json.loads(path.read_text())
        data['inbounds'].append(dict(data['inbounds'][0], tag='second', port=10443))
        path.write_text(json.dumps(data))
        entries = self.catalog()
        self.assertEqual(len(entries), 4)
        self.apply([1, 3])
        self.assert_catalog_membership([1, 3])
        self.apply([2, 4])
        self.assert_catalog_membership([2, 4])

    def test_newly_installed_ws_generates_only_selected_subscription(self):
        self.add_xray('03_VLESS_WS_inbounds.json')
        self.apply([2])
        output = self.root / 'subscriptions'
        self.run_shell(f'currentInstallProtocolType=,0,1,7,12,; showAccounts 1 alice {shlex.quote(str(output))}')
        lines = (output / 'default' / 'alice').read_text().splitlines()
        self.assertEqual(len(lines), 1)
        uri = urlsplit(lines[0])
        self.assertEqual(uri.username, TARGET)
        self.assertEqual(parse_qs(uri.query)['type'], ['ws'])

    def test_mixed_xray_hysteria_tuic_can_share_arbitrary_subset(self):
        conf, env = self.singbox()
        self.add_singbox(conf, '06_hysteria2_inbounds.json', 'hysteria2')
        self.add_singbox(conf, '09_tuic_inbounds.json', 'tuic')
        entries = self.catalog(env)
        self.assertEqual(len(entries), 5)
        selected = [entry['choice'] for entry in entries
                    if entry['core'] == 'sing-box' or 'XHTTP' in entry['file']]
        self.run_shell(f'setUserProtocols {TARGET} alice {shlex.quote(json.dumps(selected))}', env=env)
        self.assert_catalog_membership(selected, env)
        users = json.loads(self.run_shell('collectProtocolUserIdentities', env=env).stdout)
        self.assertIn({'id': TARGET, 'key': 'alice'},
                      [{key: user[key] for key in ('id', 'key')} for user in users])
        tuic = json.loads((conf / '09_tuic_inbounds.json').read_text())['inbounds'][0]['users'][-1]
        self.assertEqual(tuic['uuid'], TARGET)
        self.assertEqual(tuic['password'], TARGET)
        self.run_shell('removeUser', '1\n', env=env)
        self.assert_catalog_membership([], env)
        self.assert_owner_unchanged()

    def test_singbox_only_catalog_deduplicates_and_handles_all_user_schemas(self):
        conf, env = self.singbox()
        for index, protocol in enumerate(('vless', 'vmess', 'trojan', 'hysteria2', 'tuic', 'naive', 'anytls'), 1):
            self.add_singbox(conf, f'{index:02d}_{protocol}_inbounds.json', protocol, empty=True)
        env.update(TEST_CONFIG_PATH=str(conf) + '/', TEST_CORE_TYPE='2')
        entries = self.catalog(env)
        self.assertEqual(len(entries), 7)
        self.run_shell(f'addUser', f'1\n{TARGET}\nalice\n2,3,4,5,6,7\n', env=env)
        self.assert_catalog_membership([2, 3, 4, 5, 6, 7], env)
        naive = json.loads((conf / '06_naive_inbounds.json').read_text())['inbounds'][0]['users'][-1]
        self.assertEqual(naive['username'], 'alice-naive')
        self.assertEqual(naive['password'], TARGET)
        self.run_shell('manageUserProtocols', '1\n1\n', env=env)
        self.assert_catalog_membership([1], env)
        self.run_shell('removeUser', '1\n', env=env)
        self.assert_catalog_membership([], env)

    def test_singbox_check_failure_restores_both_cores(self):
        conf, env = self.singbox()
        self.add_singbox(conf, '06_hysteria2_inbounds.json', 'hysteria2')
        before = {path: path.read_bytes() for path in [*self.conf.glob('*.json'), *conf.glob('*.json')]}
        env['TEST_SINGBOX_FAIL'] = '1'
        self.run_shell(f"setUserProtocols {TARGET} alice '[1,4]'", env=env, expected=1)
        self.assertEqual(before, {path: path.read_bytes() for path in before})

    def test_user_protocol_overview_shows_each_users_actual_subset(self):
        self.apply([3])
        self.apply([1, 2], OTHER, 'bob')
        before = self.snapshot()
        result = self.run_shell('reloadCore() { return 71; }; subscribe() { return 72; }; viewUserProtocols')
        sections = {section.split('\n')[0]: section.split('\n')[1]
                    for section in result.stdout.split('用户：')[1:]}
        self.assertEqual(sections['alice'], '已授权：3.VLESS XHTTP [xray]')
        self.assertEqual(sections['bob'], '已授权：1.VLESS TCP [xray]、2.VLESS vision reality [xray]')
        self.assertEqual(before, self.snapshot())

    def test_user_protocol_overview_reflects_changed_authorizations(self):
        self.apply([3])
        self.apply([2])
        result = self.run_shell('viewUserProtocols')
        alice = result.stdout.split('用户：alice\n')[1].split('\n\n')[0]
        self.assertEqual(alice, '已授权：2.VLESS vision reality [xray]')

    def test_user_protocol_overview_includes_cross_core_combinations(self):
        conf, env = self.singbox()
        self.add_singbox(conf, '06_hysteria2_inbounds.json', 'hysteria2')
        self.run_shell(f"setUserProtocols {TARGET} alice '[3,4]'", env=env)
        result = self.run_shell('viewUserProtocols', env=env)
        alice = result.stdout.split('用户：alice\n')[1].split('\n\n')[0]
        self.assertEqual(alice, '已授权：3.VLESS XHTTP [xray]、4.hysteria2 [sing-box]')

    def test_custom_username_is_preserved_in_config_views_and_subscription(self):
        for raw, expected_key in (
                ('personal', 'personal'),
                ('xt9', 'xt9'),
                ('personal XT9', 'personal_XT9'),
                ('alice-phone', 'alice-phone'),
                ('张三', '张三'),
                ('alice-phone-2', 'alice-phone-2')):
            with self.subTest(name=raw):
                self.reset_configs()
                self.run_shell('addUser', f'1\n{TARGET}\n{raw}\n3\n')
                users = json.loads(self.run_shell('collectProtocolUserIdentities').stdout)
                self.assertEqual(next(user['key'] for user in users if user['id'] == TARGET), expected_key)
                accounts = json.loads(self.run_shell('collectAccountUsers').stdout)
                self.assertIn(expected_key, [user['key'] for user in accounts])
                self.assertEqual(self.subscription_protocols(expected_key), [3])
                self.assertIn(f'用户：{expected_key}\n', self.run_shell('viewUserProtocols').stdout)

    def test_empty_username_keeps_original_uuid_prefix(self):
        self.run_shell('addUser', f'1\n{TARGET}\n\n3\n')
        expected_name = TARGET.split('-')[0]
        users = json.loads(self.run_shell('collectProtocolUserIdentities').stdout)
        self.assertEqual(next(user['key'] for user in users if user['id'] == TARGET), expected_name)
        self.assertEqual(self.subscription_protocols(expected_name), [3])

    def test_manually_entered_uuid_name_is_not_abbreviated(self):
        self.run_shell('addUser', f'1\n{TARGET}\n{TARGET}\n3\n')
        users = json.loads(self.run_shell('collectProtocolUserIdentities').stdout)
        self.assertEqual(next(user['key'] for user in users if user['id'] == TARGET), TARGET)
        self.assertEqual(self.subscription_protocols(TARGET), [3])

    def test_users_with_same_name_prefix_are_independent(self):
        self.run_shell('addUser', f'1\n{TARGET}\nalice-phone\n3\n')
        self.run_shell('addUser', f'1\n{OTHER}\nalice-tablet\n1,2\n')
        users = json.loads(self.run_shell('collectProtocolUserIdentities').stdout)
        self.assertEqual({user['key'] for user in users}, {'owner', 'alice-phone', 'alice-tablet'})
        self.assertIn('用户名不可重复', self.run_shell(f'currentCustomUUID={TARGET}; customUserEmail', 'alice-phone\n').stdout)
        self.assert_membership(TARGET, [3])
        self.assert_membership(OTHER, [1, 2])
        self.assertEqual(self.subscription_protocols('alice-phone'), [3])

    def test_protocol_changes_keep_complete_custom_username(self):
        self.run_shell('addUser', f'1\n{TARGET}\nalice-phone\n3\n')
        self.run_shell('manageUserProtocols', '1\n1,2\n')
        self.assertEqual(self.subscription_protocols('alice-phone'), [1, 2])
        self.run_shell('removeUser', '1\n')
        self.assert_membership(TARGET, [])
        self.assert_owner_unchanged()

    def test_protocol_suffix_does_not_absorb_first_users_name(self):
        self.run_shell('addUser', f'1\n{TARGET}\nalice-phone\n3\n')
        self.run_shell(f"setUserProtocols {OWNER} owner '[]'")
        self.run_shell('addUser', f'1\n{OTHER}\nbob-tablet\n3\n')
        data = json.loads((self.conf / DEFINITIONS[3][0]).read_text())
        email = next(client['email'] for client in data['inbounds'][0]['settings']['clients'] if client['id'] == OTHER)
        self.assertEqual(email, 'bob-tablet-VLESS_Reality_XHTTP')

    def test_existing_user_prefix_alias_displays_in_views_and_menus_without_modifying_configs(self):
        self.apply([1, 2, 3], TARGET, '088e8c67')
        self.apply([1, 3], OTHER, 'b1479f49')
        before = self.snapshot()

        # 菜单 9：给 088e8c67 设置备注 personal，给 b1479f49 设置备注 xt9
        self.run_shell('manageUserPrefix', '1\npersonal\n')
        self.run_shell('manageUserPrefix', '2\nxt9\n')
        # 底层入站配置完全不变，保证现有订阅链接不受影响
        self.assertEqual(before, self.snapshot())

        # 菜单 8（查看全部用户协议）直接显示备注名称，不拼编码
        overview = self.run_shell('viewUserProtocols').stdout
        self.assertIn('用户：personal\n', overview)
        self.assertIn('用户：xt9\n', overview)
        self.assertNotIn('personal_088e8c67', overview)

        # 菜单 7（修改用户协议）用户列表和当前用户提示均直接显示备注名称
        change_out = self.run_shell('manageUserProtocols', '1\n3\n').stdout
        self.assertIn('1.personal', change_out)
        self.assertIn('2.xt9', change_out)
        self.assertIn('当前用户：personal', change_out)
        self.assert_membership(TARGET, [3])
        # 订阅仍沿用原 key 088e8c67，现有订阅不失效
        self.assertEqual(self.subscription_protocols('088e8c67'), [3])

        # 清空备注名称后恢复显示原始编码
        self.run_shell('manageUserPrefix', '2\n-\n')
        overview_after = self.run_shell('viewUserProtocols').stdout
        self.assertIn('用户：b1479f49\n', overview_after)
        self.assertNotIn('用户：xt9\n', overview_after)

        # 删除用户时自动清理备注映射
        self.run_shell('removeUser', '1\n')
        prefix_map = json.loads((self.root / 'user_prefixes.json').read_text())
        self.assertNotIn('088e8c67', prefix_map)

    def test_initializers_keep_full_custom_name_and_legacy_prefix(self):
        for core, function in (('xray', 'initXrayClients'), ('sing-box', 'initSingBoxClients')):
            with self.subTest(core=core):
                identity = 'id' if core == 'xray' else 'uuid'
                name_field = 'email' if core == 'xray' else 'name'
                clients = [{identity: TARGET, name_field: 'alice-phone-VLESS_TCP/TLS_Vision'},
                           {identity: OWNER, name_field: 'a1b2c3d4-VLESS_TCP/TLS_Vision'}]
                result = self.run_shell(f'currentClients={shlex.quote(json.dumps(clients))}; {function} 0')
                actual = json.loads(result.stdout)
                self.assertEqual([client[name_field] for client in actual],
                                 ['alice-phone-VLESS_TCP/TLS_Vision', 'a1b2c3d4-VLESS_TCP/TLS_Vision'])

    def test_xray_native_hysteria2_and_socks5_exclusion(self):
        (self.conf / '06_hysteria2_inbounds.json').write_text(json.dumps({
            'inbounds': [{
                'protocol': 'hysteria',
                'tag': 'hysteria',
                'port': 24446,
                'settings': {
                    'version': 2,
                    'users': [{'auth': OWNER, 'email': 'owner-xray_hysteria2'}],
                },
            }]
        }))
        conf, env = self.singbox()
        (conf / '20_socks5_inbounds.json').write_text(json.dumps({
            'inbounds': [{
                'type': 'socks',
                'tag': 'socks-in',
                'listen_port': 10808,
                'users': [{'username': 'socksuser', 'password': 'sockspassword'}],
            }]
        }))
        entries = self.catalog(env)
        self.assertEqual(len(entries), 4)
        hy2 = next(entry for entry in entries if Path(entry['file']).name == '06_hysteria2_inbounds.json')
        self.assertEqual(hy2['core'], 'xray')
        self.assertEqual(hy2['identity'], 'auth')
        self.assertEqual(hy2['path'], ['inbounds', 0, 'settings', 'users'])
        self.run_shell(f'setUserProtocols {TARGET} alice-hy2 {shlex.quote(json.dumps([hy2["choice"]]))}', env=env)
        self.assert_catalog_membership([hy2['choice']], env)
        users = json.loads((self.conf / '06_hysteria2_inbounds.json').read_text())['inbounds'][0]['settings']['users']
        added = next(user for user in users if user['auth'] == TARGET)
        self.assertEqual(added['email'], 'alice-hy2-xray_hysteria2')
        identities = json.loads(self.run_shell('collectProtocolUserIdentities', env=env).stdout)
        self.assertIn({'id': TARGET, 'key': 'alice-hy2'},
                      [{key: user[key] for key in ('id', 'key')} for user in identities])
        self.run_shell(f"setUserProtocols {TARGET} alice-hy2 '[]'", env=env)
        self.assert_catalog_membership([], env)
        self.assert_owner_unchanged()

    def test_socks5_route_reference_blocks_unselecting_inbound(self):
        self.apply([1, 3])
        before = self.snapshot()
        body = f"""
socks5OutboundCheckUserRemoval() {{
    local file=$2
    if jq -e '.inbounds[] | select(.tag == "node-3")' "$file" >/dev/null 2>&1; then
        return 1
    fi
    return 0
}}
setUserProtocols {TARGET} alice '[1]'
"""
        self.run_shell(body, expected=1)
        self.assertEqual(before, self.snapshot())
        body_keep = f"""
socks5OutboundCheckUserRemoval() {{
    local file=$2
    if jq -e '.inbounds[] | select(.tag == "node-3")' "$file" >/dev/null 2>&1; then
        return 1
    fi
    return 0
}}
setUserProtocols {TARGET} alice '[2,3]'
"""
        self.run_shell(body_keep, expected=0)
        self.assert_membership(TARGET, [2, 3])

    def test_alias_install_from_home_and_custom_path_updates_vasma(self):
        install_dir = self.root / 'etc-v2ray-agent'
        bin_dir = self.root / 'usr-bin'
        sbin_dir = self.root / 'usr-sbin'
        fake_home = self.root / 'home'
        for directory in (install_dir, bin_dir, sbin_dir, fake_home):
            directory.mkdir()

        # 1) 模拟 wget 到 $HOME/install.sh 后执行
        home_script = fake_home / 'install.sh'
        home_script.write_text(SOURCE)
        home_script.chmod(0o700)
        body = f'''
HOME={shlex.quote(str(fake_home))}
v2rayAgentInstallDir={shlex.quote(str(install_dir))}
vasmaBinDir={shlex.quote(str(bin_dir))}
vasmaSbinDir={shlex.quote(str(sbin_dir))}
currentScriptPath={shlex.quote(str(home_script))}
aliasInstall
'''
        result = self.run_shell(body)
        target = install_dir / 'install.sh'
        self.assertTrue(target.exists())
        self.assertEqual(target.read_text(), SOURCE)
        self.assertFalse(home_script.exists())
        self.assertEqual((bin_dir / 'vasma').resolve(), target.resolve())
        self.assertIn('快捷方式创建成功', result.stdout)

        # 2) 模拟从任意自定义路径覆盖旧脚本并修复旧的 sbin/vasma 链接
        old_target = self.root / 'old-upstream.sh'
        old_target.write_text('#!/usr/bin/env bash\necho old\n')
        (sbin_dir / 'vasma').symlink_to(old_target)
        custom_dir = self.root / 'download'
        custom_dir.mkdir()
        custom_script = custom_dir / 'my-custom.sh'
        updated_source = SOURCE + '\n# custom-marker\n'
        custom_script.write_text(updated_source)
        custom_script.chmod(0o700)
        body_custom = f'''
HOME={shlex.quote(str(fake_home))}
v2rayAgentInstallDir={shlex.quote(str(install_dir))}
vasmaBinDir={shlex.quote(str(bin_dir))}
vasmaSbinDir={shlex.quote(str(sbin_dir))}
currentScriptPath={shlex.quote(str(custom_script))}
aliasInstall
'''
        self.run_shell(body_custom)
        self.assertEqual(target.read_text(), updated_source)
        self.assertTrue(custom_script.exists())
        self.assertEqual((bin_dir / 'vasma').resolve(), target.resolve())
        self.assertEqual((sbin_dir / 'vasma').resolve(), target.resolve())

    def test_update_script_uses_custom_repo_url_and_rebinds_vasma(self):
        install_dir = self.root / 'etc-v2ray-agent'
        bin_dir = self.root / 'usr-bin'
        sbin_dir = self.root / 'usr-sbin'
        for directory in (install_dir, bin_dir, sbin_dir):
            directory.mkdir()
        url_log = self.root / 'wget-url.txt'
        sample = '#!/usr/bin/env bash\necho "当前版本：v3.6.2"\necho "当前版本：v3.6.2"\n'
        body = f'''
v2rayAgentInstallDir={shlex.quote(str(install_dir))}
vasmaBinDir={shlex.quote(str(bin_dir))}
vasmaSbinDir={shlex.quote(str(sbin_dir))}
customScriptRepo=ericellis7/v2ray-agent
customScriptBranch=master
customScriptURL="https://raw.githubusercontent.com/${{customScriptRepo}}/${{customScriptBranch}}/install.sh"
wget() {{
    local out="" url=""
    while (($# > 0)); do
        if [[ "$1" == "-O" ]]; then out=$2; shift 2
        elif [[ "$1" == -* ]]; then shift
        else url=$1; shift; fi
    done
    printf '%s' "$url" > {shlex.quote(str(url_log))}
    printf '%s' {shlex.quote(sample)} > "$out"
}}
(updateV2RayAgent 1)
'''
        result = self.run_shell(body)
        self.assertEqual(url_log.read_text(), 'https://raw.githubusercontent.com/ericellis7/v2ray-agent/master/install.sh')
        target = install_dir / 'install.sh'
        self.assertEqual(target.read_text(), sample)
        self.assertEqual((bin_dir / 'vasma').resolve(), target.resolve())
        self.assertIn('ericellis7/v2ray-agent/master/install.sh', result.stdout)

    def test_legacy_reality_and_xhttp_tls_routing_migrates_without_touching_custom_rules(self):
        legacy_dir = self.root / 'legacy-conf'
        legacy_dir.mkdir()
        reality_file = legacy_dir / '07_VLESS_vision_reality_inbounds.json'
        reality_file.write_text(json.dumps({
            'inbounds': [
                {'tag': 'dokodemo-in', 'port': 11921, 'protocol': 'dokodemo-door',
                 'settings': {'address': '127.0.0.1', 'port': 45987, 'network': 'tcp'},
                 'sniffing': {'enabled': True, 'destOverride': ['tls'], 'routeOnly': True}},
                {'listen': '127.0.0.1', 'port': 45987, 'protocol': 'vless',
                 'settings': {'clients': [{'id': OWNER, 'email': 'owner-vless_reality_vision'}]}}
            ],
            'routing': {
                'rules': [
                    {'inboundTag': ['dokodemo-in'], 'domain': ['www.example.com'], 'outboundTag': 'z_direct_outbound'},
                    {'inboundTag': ['dokodemo-in'], 'outboundTag': 'blackhole_out'},
                ]
            }
        }))
        xhttp_tls_file = legacy_dir / '14_VLESS_XHTTP_TLS_inbounds.json'
        xhttp_tls_file.write_text(json.dumps({
            'inbounds': [
                {'listen': '127.0.0.1', 'port': 45988, 'protocol': 'vless', 'tag': 'VLESSXHTTPTLS'},
                {'listen': '0.0.0.0', 'port': 24445, 'protocol': 'dokodemo-door', 'tag': 'dokodemo-in-VLESSXHTTPTLS'}
            ],
            'routing': {
                'rules': [
                    {'type': 'field', 'inboundTag': ['dokodemo-in-VLESSXHTTPTLS'], 'outboundTag': 'z_direct_outbound'}
                ]
            }
        }))
        self.run_shell(f'xrayRoutingMigrateLegacyInbounds {shlex.quote(str(legacy_dir))}')
        migrated_reality = json.loads(reality_file.read_text())
        self.assertNotIn('routing', migrated_reality)
        self.assertEqual(migrated_reality['inbounds'][0]['tag'], 'dokodemo-in-VLESSReality')
        migrated_xhttp_tls = json.loads(xhttp_tls_file.read_text())
        self.assertNotIn('routing', migrated_xhttp_tls)

        # Genuine custom routing rule in 07 must NOT be stripped silently.
        reality_file.write_text(json.dumps({
            'inbounds': migrated_reality['inbounds'],
            'routing': {'rules': [{'inboundTag': ['custom-in'], 'outboundTag': 'socks5_custom'}]}
        }))
        self.run_shell(f'xrayRoutingMigrateLegacyInbounds {shlex.quote(str(legacy_dir))}')
        self.assertIn('routing', json.loads(reality_file.read_text()))

    def test_suspend_and_resume_user_restores_exact_protocols_and_preserves_identity(self):
        self.apply([1, 3], TARGET, '088e8c67')
        self.run_shell('manageUserPrefix', '1\npersonal\n')

        # 停用用户（列表第 1 项是 088e8c67 / personal）
        out = self.run_shell('manageUserSuspension', '1\n').stdout
        self.assertIn('已停用用户 personal', out)
        self.assert_membership(TARGET, [])
        self.assert_owner_unchanged()

        # 停用期间在 8.查看全部用户协议 中可见，且 UUID / 用户名不允许重复创建
        overview = self.run_shell('viewUserProtocols').stdout
        self.assertIn('用户：personal [已停用]\n', overview)
        self.assertIn('原授权：VLESS TCP [xray]、VLESS XHTTP [xray]', overview)
        self.assertIn('UUID不可重复', self.run_shell('customUUID', TARGET + '\n').stdout)
        self.assertIn('用户名不可重复', self.run_shell('customUserEmail', '088e8c67\n').stdout)

        # 即使中间新增了其他协议导致编号偏移，恢复仍按 (file, index) 精准还原原协议组合
        self.add_xray('03_VLESS_WS_inbounds.json')
        resume_out = self.run_shell('manageUserSuspension', '1\n').stdout
        self.assertIn('1.personal [已停用]', resume_out)
        self.assertIn('已恢复用户 personal 的原协议授权', resume_out)
        self.assert_membership(TARGET, [1, 3])
        self.assertEqual(self.subscription_protocols('088e8c67'), [1, 3])
        self.assertEqual(json.loads((self.root / 'user_suspended.json').read_text()), {})

        # 停用后再直接删除用户，应同时清理停用快照与备注映射
        self.run_shell('manageUserSuspension', '1\n')
        self.run_shell('removeUser', '1\n')
        self.assertEqual(json.loads((self.root / 'user_suspended.json').read_text()), {})
        self.assertNotIn('088e8c67', json.loads((self.root / 'user_prefixes.json').read_text()))

    def test_xray_traffic_stats_enable_query_reset_disable_and_rollback(self):
        self.apply([1, 3], TARGET, '088e8c67')
        self.apply([2], OTHER, 'xt9')
        self.run_shell('manageUserPrefix', '1\npersonal\n')
        (self.conf / '12_policy.json').write_text(json.dumps({
            'policy': {'levels': {'0': {'handshake': 2, 'connIdle': 260}}}
        }))

        # 1) 开启流量统计：生成 01_stats_api.json 并保留 12_policy.json 原有字段
        self.run_shell('enableXrayTrafficStats 10086')
        stats_cfg = json.loads((self.conf / '01_stats_api.json').read_text())
        self.assertEqual(stats_cfg['api']['listen'], '127.0.0.1:10086')
        self.assertEqual(stats_cfg['api']['services'], ['StatsService'])
        self.assertEqual(stats_cfg['stats'], {})
        policy_cfg = json.loads((self.conf / '12_policy.json').read_text())
        self.assertEqual(policy_cfg['policy']['levels']['0']['handshake'], 2)
        self.assertTrue(policy_cfg['policy']['levels']['0']['statsUserUplink'])
        self.assertTrue(policy_cfg['policy']['levels']['0']['statsUserDownlink'])

        # 2) 模拟两天、跨重启的多次增量收割，验证持久化累计、按日/按月汇总与清零
        stats_payload = self.root / 'mock_stats.json'
        self.validator.write_text(f'''#!/bin/bash
if [[ "$1" == "api" && "$2" == "statsquery" ]]; then
    if [[ -f {shlex.quote(str(stats_payload))} ]]; then
        cat {shlex.quote(str(stats_payload))}
        if [[ "$*" == *"-reset=true"* ]]; then
            printf '{{"stat":[]}}\\n' > {shlex.quote(str(stats_payload))}
        fi
    else
        printf '{{"stat":[]}}\\n'
    fi
    exit 0
fi
exit "${{TEST_CHECK_FAIL:-0}}"
''')
        self.validator.chmod(0o755)

        # 第一天（2026-12-22）：收割一次（随后模拟重启 Xray 内存清零）
        stats_payload.write_text(json.dumps({'stat': [
            {'name': 'user>>>088e8c67-VLESS_TCP/TLS_Vision>>>traffic>>>uplink', 'value': '1048576'},
            {'name': 'user>>>088e8c67-VLESS_TCP/TLS_Vision>>>traffic>>>downlink', 'value': '3145728'},
        ]}))
        self.run_shell('trafficStatsToday=2026-12-22; syncXrayUserTrafficStats')

        # 第二天（2026-12-23）：新产生流量，累计不应丢失第一天的数据
        stats_payload.write_text(json.dumps({'stat': [
            {'name': 'user>>>088e8c67-VLESS_Reality_XHTTP>>>traffic>>>uplink', 'value': '1048576'},
            {'name': 'user>>>088e8c67-VLESS_TCP/TLS_Vision>>>traffic>>>downlink', 'value': '2097152'},
            {'name': 'user>>>xt9-vless_reality_vision>>>traffic>>>downlink', 'value': '2048'},
        ]}))
        view_out = self.run_shell('trafficStatsToday=2026-12-23; viewXrayUserTrafficStats').stdout
        self.assertIn('用户：personal | 今日：3.000 MB (↑1.000 MB ↓2.000 MB) | 本月：7.000 MB | 累计：7.000 MB', view_out)
        self.assertIn('用户：xt9      | 今日：2.000 KB (↑     0 B ↓2.000 KB) | 本月：2.000 KB | 累计：2.000 KB', view_out)
        self.assertIn('用户：owner    | 今日：     0 B (↑     0 B ↓     0 B) | 本月：     0 B | 累计：     0 B', view_out)

        # 按月查询（2026-12）应包含两天总和（↑2.000 MB ↓5.000 MB 合计 7.000 MB）且各列严格对齐
        month_out = self.run_shell('trafficStatsToday=2026-12-23; viewXrayTrafficByMonth 2026-12').stdout
        self.assertIn('用户：personal | 上行：2.000 MB | 下行：5.000 MB | 合计：7.000 MB', month_out)
        self.assertIn('用户：xt9      | 上行：     0 B | 下行：2.000 KB | 合计：2.000 KB', month_out)

        # 按日查询：指定日期 & 最近 7 天明细
        day_out = self.run_shell('trafficStatsToday=2026-12-23; viewXrayTrafficByDay 2026-12-22').stdout
        self.assertIn('用户：personal | 上行：1.000 MB | 下行：3.000 MB | 合计：4.000 MB', day_out)
        recent_out = self.run_shell('trafficStatsToday=2026-12-23; viewXrayTrafficByDay').stdout
        self.assertIn('2026-12-23 | 上行：1.000 MB | 下行：2.000 MB | 合计：3.000 MB', recent_out)
        self.assertIn('2026-12-22 | 上行：1.000 MB | 下行：3.000 MB | 合计：4.000 MB', recent_out)

        # 菜单 6 确认清零后，持久化记录清零
        self.run_shell('manageUserTrafficStats', '6\ny\n')
        self.assertEqual(json.loads((self.root / 'user_traffic.json').read_text())['users'], {})

        # 3) 关闭失败时完整回滚
        before_stats = (self.conf / '01_stats_api.json').read_bytes()
        before_policy = (self.conf / '12_policy.json').read_bytes()
        self.run_shell('disableXrayTrafficStats', env={'TEST_CHECK_FAIL': '1'}, expected=1)
        self.assertEqual((self.conf / '01_stats_api.json').read_bytes(), before_stats)
        self.assertEqual((self.conf / '12_policy.json').read_bytes(), before_policy)

        # 4) 正常关闭删除 01_stats_api.json 并清理 policy 统计开关
        self.run_shell('disableXrayTrafficStats')
        self.assertFalse((self.conf / '01_stats_api.json').exists())
        policy_after = json.loads((self.conf / '12_policy.json').read_text())
        self.assertEqual(policy_after['policy']['levels']['0'], {'handshake': 2, 'connIdle': 260})

    def test_upgrade_core_safely_prechecks_and_rolls_back_on_start_failure(self):
        agent_root = self.root / 'agent-root'
        xr_dir = agent_root / 'xray'
        xr_conf = xr_dir / 'conf'
        xr_conf.mkdir(parents=True)
        (xr_conf / '02_VLESS_TCP_inbounds.json').write_text((self.conf / DEFINITIONS[1][0]).read_text())
        live_bin = xr_dir / 'xray'
        live_bin.write_text('#!/bin/bash\necho old-xray\nexit 0\n')
        live_bin.chmod(0o755)
        stop_log = self.root / 'stop.log'

        # 1) 新版本预检失败：不停止原服务，不替换原二进制
        body_precheck_fail = f'''
v2rayAgentRoot={shlex.quote(str(agent_root))}
xrayConfigPath={shlex.quote(str(xr_conf) + '/')}
installCoreRelease() {{
    cat <<'EOF' >"$3"
#!/bin/bash
if [[ "$1" == "run" && "$2" == "-test" ]]; then exit 1; fi
echo new-bad-precheck
EOF
    chmod 755 "$3"
}}
handleXray() {{ printf '%s\\n' "$1" >> {shlex.quote(str(stop_log))}; }}
upgradeCoreSafely xray v26.99.0
'''
        self.run_shell(body_precheck_fail, expected=1)
        self.assertFalse(stop_log.exists())
        self.assertIn('old-xray', live_bin.read_text())

        # 2) 新版本预检通过但启动失败：自动回滚到原二进制并重新拉起服务
        events_log = self.root / 'events.log'
        body_start_fail = f'''
v2rayAgentRoot={shlex.quote(str(agent_root))}
xrayConfigPath={shlex.quote(str(xr_conf) + '/')}
installCoreRelease() {{
    cat <<'EOF' >"$3"
#!/bin/bash
echo new-broken-runtime
exit 0
EOF
    chmod 755 "$3"
}}
handleXray() {{
    printf '%s:%s\\n' "$1" "$(grep -oE 'old-xray|new-broken-runtime' {shlex.quote(str(live_bin))})" >> {shlex.quote(str(events_log))}
    if [[ "$1" == "start" ]] && grep -q new-broken-runtime {shlex.quote(str(live_bin))}; then
        return 1
    fi
    return 0
}}
upgradeCoreSafely xray v26.99.1
'''
        res = self.run_shell(body_start_fail, expected=1)
        self.assertIn('已自动回滚到原版 xray 并恢复服务', res.stdout)
        self.assertIn('old-xray', live_bin.read_text())
        self.assertEqual(events_log.read_text().splitlines(),
                         ['stop:old-xray', 'start:new-broken-runtime', 'start:old-xray'])

        # 3) 正常升级：预检通过、切换二进制并成功启动
        body_ok = f'''
v2rayAgentRoot={shlex.quote(str(agent_root))}
xrayConfigPath={shlex.quote(str(xr_conf) + '/')}
installCoreRelease() {{
    cat <<'EOF' >"$3"
#!/bin/bash
echo new-good-xray
exit 0
EOF
    chmod 755 "$3"
}}
handleXray() {{ return 0; }}
upgradeCoreSafely xray v26.99.2
'''
        ok_res = self.run_shell(body_ok)
        self.assertIn('xray 已安全切换为 v26.99.2', ok_res.stdout)
        self.assertIn('new-good-xray', live_bin.read_text())

    def test_system_doctor_reports_health_ports_cron_users_and_errors(self):
        self.apply([1, 3], TARGET, '088e8c67')
        self.run_shell('manageUserSuspension', '1\n')
        err_log = self.root / 'error.log'
        err_log.write_text('2026/12/23 [Info] ok\n2026/12/23 [Error] sample-broken-pipe\n')
        tls_dir = self.root / 'tls'
        tls_dir.mkdir()
        body = f'''
v2rayAgentRoot={shlex.quote(str(self.root))}
xrayConfigPath={shlex.quote(str(self.conf) + '/')}
doctorTlsDir={shlex.quote(str(tls_dir))}
doctorErrorLog={shlex.quote(str(err_log))}
doctorListenSnapshot=$'tcp LISTEN 0 128 0.0.0.0:443 0.0.0.0:*\\ntcp LISTEN 0 128 0.0.0.0:11921 0.0.0.0:*'
doctorCronSnapshot=$'30 1 * * * /bin/bash /etc/v2ray-agent/install.sh RenewTLS\\n*/5 * * * * /bin/bash /etc/v2ray-agent/install.sh SyncTraffic'
systemDoctor
'''
        out = self.run_shell(body).stdout
        self.assertIn('run -test 校验通过', out)
        self.assertIn('VLESS TCP [xray] -> 端口 443 [正常监听]', out)
        self.assertIn('VLESS vision reality [xray] -> 端口 11921 [正常监听]', out)
        self.assertIn('VLESS XHTTP [xray] -> 端口 15107 [未监听!]', out)
        self.assertIn('证书自动续期任务 (RenewTLS)：已配置', out)
        self.assertIn('流量自动持久化任务 (SyncTraffic)：已配置', out)
        self.assertIn('活跃 1 人，已停用 1 人', out)
        self.assertIn('sample-broken-pipe', out)

    def test_backup_and_restore_roundtrip_path_traversal_guard_and_rollback(self):
        agent_root = self.root / 'backup-root'
        xr_conf = agent_root / 'xray' / 'conf'
        tls_dir = agent_root / 'tls'
        sub_local = agent_root / 'subscribe_local'
        for d in (xr_conf, tls_dir, sub_local):
            d.mkdir(parents=True)
        for file in self.conf.glob('*.json'):
            (xr_conf / file.name).write_bytes(file.read_bytes())
        (tls_dir / 'node.example.test.crt').write_text('CERT-DATA')
        (sub_local / 'subscribeSalt').write_text('SALT-12345')
        (agent_root / 'user_prefixes.json').write_text(json.dumps({'088e8c67': 'personal'}))
        (agent_root / 'user_suspended.json').write_text(json.dumps({'u1': {'id': 'u1', 'key': 'k1', 'protocols': []}}))
        (agent_root / 'user_traffic.json').write_text(json.dumps({'version': 1, 'updatedAt': 'now', 'users': {'088e8c67': {'total': {'uplink': 10, 'downlink': 20}}}}))

        archive = self.root / 'migration.tar.gz'
        env_setup = f'''
v2rayAgentRoot={shlex.quote(str(agent_root))}
xrayConfigPath={shlex.quote(str(xr_conf) + '/')}
configPath={shlex.quote(str(xr_conf) + '/')}
'''
        self.run_shell(env_setup + f'createV2RayAgentBackup {shlex.quote(str(archive))}')
        self.assertTrue(archive.exists())

        # 破坏现有文件后一键恢复，验证所有数据完全还原
        (sub_local / 'subscribeSalt').write_text('CORRUPTED')
        (agent_root / 'user_prefixes.json').write_text('{}')
        (agent_root / 'user_traffic.json').write_text('{"version":1,"users":{}}')
        self.run_shell(env_setup + f'restoreV2RayAgentBackup {shlex.quote(str(archive))}')
        self.assertEqual((sub_local / 'subscribeSalt').read_text(), 'SALT-12345')
        self.assertEqual(json.loads((agent_root / 'user_prefixes.json').read_text()), {'088e8c67': 'personal'})
        self.assertEqual(json.loads((agent_root / 'user_traffic.json').read_text())['users']['088e8c67']['total']['downlink'], 20)

        # 恢复时校验失败应自动回滚到恢复前状态
        (sub_local / 'subscribeSalt').write_text('PRE-RESTORE-LIVE')
        self.run_shell(env_setup + f'restoreV2RayAgentBackup {shlex.quote(str(archive))}',
                       env={'TEST_CHECK_FAIL': '1'}, expected=1)
        self.assertEqual((sub_local / 'subscribeSalt').read_text(), 'PRE-RESTORE-LIVE')

        # 路径穿越压缩包必须被拒绝
        evil_archive = self.root / 'evil.tar.gz'
        import tarfile
        with tarfile.open(evil_archive, 'w:gz') as tf:
            info = tarfile.TarInfo(name='../escape.txt')
            payload = b'bad'
            info.size = len(payload)
            import io
            tf.addfile(info, io.BytesIO(payload))
        self.run_shell(env_setup + f'restoreV2RayAgentBackup {shlex.quote(str(evil_archive))}', expected=1)

    def test_script_keeps_installer_entrypoint(self):
        self.assertEqual(SOURCE.rstrip().splitlines()[-1], 'menu')
        result = subprocess.run(['bash', '-n', str(REPO / 'install.sh')], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
