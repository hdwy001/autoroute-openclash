'use strict';
'require view';
'require rpc';
'require ui';

const callStatus = rpc.declare({
	object: 'autoroute',
	method: 'status',
	expect: {}
});

const callDisable = rpc.declare({
	object: 'autoroute',
	method: 'disable',
	expect: {}
});

return view.extend({
	load: function() {
		return callStatus().catch(function(err) {
			return { ok: false, error: String(err) };
		});
	},

	render: function(res) {
		const d = (res && res.data) ? res.data : {};
		const path = d.path_status || {};
		const prov = d.provider || {};
		const obs = d.observer || {};
		const resrc = d.resources || {};

		const rows = [
			[ _('Version'), d.version || '0.1.0-alpha' ],
			[ _('Configured / Effective Mode'), (d.mode || 'OFF') + ' / ' + (d.effective_mode || 'OFF') ],
			[ _('Fallback Policy'), d.fallback_policy || 'ORIGINAL' ],
			[ _('AUTO_FAST'), d.auto_fast_status || 'DEFERRED (Batch C)' ],
			[ _('Real Exit Verification'), (path.direct_verified && path.proxy_verified) ? _('VERIFIED') : _('PATH_UNVERIFIED') ],
			[ _('Proxy Group / Chain'), (path.proxy_group || '-') + ' (' + ((path.proxy_chain || []).join(' -> ') || '-') + ')' ],
			[ _('Dynamic Providers'), 'DIRECT=' + (prov.direct_count || 0) + ', PROXY=' + (prov.proxy_count || 0) + ' (applied gen ' + (prov.applied_generation || 0) + '/' + (prov.desired_generation || 0) + ')' ],
			[ _('Observation Coverage'), obs.limited_coverage ? _('LIMITED_COVERAGE: ') + (obs.coverage_note || '') : (obs.coverage_note || '-') ],
			[ _('Cache Entries'), String(d.cache_entries || 0) ],
			[ _('Resources'), 'MemAvailable=' + (resrc.mem_available_mib ?? '-') + ' MiB, RSS=' + (resrc.process_rss_mib ?? '-') + ' MiB, Pressure=' + (resrc.pressure_level || '-') ],
			[ _('Degraded Reason'), d.degraded_reason || _('None') ]
		];

		const table = E('table', { 'class': 'table' },
			rows.map(function(r) {
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '35%' }, r[0]),
					E('td', { 'class': 'td left' }, r[1])
				]);
			})
		);

		const disableBtn = E('button', {
			'class': 'btn cbi-button cbi-button-negative',
			'click': function() {
				if (!window.confirm(_('Switch AutoRoute to safe OFF mode and clear dynamic rules?'))) {
					return;
				}
				callDisable().then(function() {
					ui.addNotification(null, E('p', _('AutoRoute switched to OFF and dynamic rules cleared.')));
					window.location.reload();
				});
			}
		}, _('Emergency Disable (OFF)'));

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('AutoRoute for OpenClash — Overview')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Active probing covers HTTPS TCP/443 handshakes only; it does not replay HTTP requests or guarantee non-443/UDP/API availability.')),
			(!res || !res.ok)
				? E('div', { 'class': 'alert-message warning' }, _('Daemon unreachable or in OFF mode: ') + (res && res.error ? res.error : ''))
				: E('div'),
			table,
			E('div', { 'class': 'cbi-page-actions' }, [ disableBtn ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
