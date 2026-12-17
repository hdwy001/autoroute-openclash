'use strict';
'require view';
'require form';

return view.extend({
	render: function() {
		const m = new form.Map('autoroute', _('AutoRoute Settings'),
			_('Default installation runs in OFF mode. AUTO_FAST (pre-DNS Gateway) is DEFERRED (Batch C) and disabled in v0.1.0-alpha.'));

		const s = m.section(form.NamedSection, 'main', 'autoroute', _('General'));

		const oEn = s.option(form.Flag, 'enabled', _('Enable Service'));
		oEn.rmempty = false;

		const oMode = s.option(form.ListValue, 'mode', _('Operating Mode'));
		oMode.value('OFF', _('OFF — Disabled (Default)'));
		oMode.value('OBSERVE', _('OBSERVE — Passive learning only, no routing changes'));
		oMode.value('AUTO_ASYNC', _('AUTO_ASYNC — Async dynamic provider updates (requires verified paths)'));
		oMode.default = 'OFF';

		const oFallback = s.option(form.ListValue, 'fallback_policy', _('Unknown Domain Fallback'),
			_('ORIGINAL keeps existing OpenClash rules. DIRECT_FIRST tries direct first in approved learnable scope (first connection may fail before learning completes).'));
		oFallback.value('ORIGINAL', _('ORIGINAL (Recommended Default)'));
		oFallback.value('DIRECT_FIRST', _('DIRECT_FIRST (Requires Opt-In & Sufficient Coverage)'));
		oFallback.default = 'ORIGINAL';

		const oOptIn = s.option(form.Flag, 'direct_first_opt_in', _('Explicitly Opt-In to DIRECT_FIRST'));
		oOptIn.depends('fallback_policy', 'DIRECT_FIRST');

		const oBackend = s.option(form.ListValue, 'provider_backend', _('Dynamic Provider Backend'));
		oBackend.value('auto', _('Auto (RAM file -> Home RAM -> Loopback HTTP -> Observe Only)'));
		oBackend.value('ram_file', _('RAM file (/tmp/autoroute/providers)'));
		oBackend.value('loopback_http', _('Loopback HTTP (127.0.0.1 only)'));
		oBackend.value('observe_only', _('Observe Only (No provider publish)'));

		const oConc = s.option(form.Value, 'max_concurrency', _('Probe Concurrency (1-3)'));
		oConc.datatype = 'range(1,3)';
		oConc.default = '2';

		const oCache = s.option(form.Value, 'cache_max_entries', _('Max Cache Entries (64-5000)'));
		oCache.datatype = 'range(64,5000)';
		oCache.default = '2000';

		const oMemSafe = s.option(form.Value, 'mem_safe_mode_mib', _('Safe-Mode MemAvailable Threshold (MiB)'));
		oMemSafe.datatype = 'uinteger';
		oMemSafe.default = '24';

		return m.render();
	}
});
