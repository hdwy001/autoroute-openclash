'use strict';
'require view';
'require form';

return view.extend({
	render: function() {
		const m = new form.Map('autoroute', _('Lists & Proxy Groups'),
			_('Explicit force rules take precedence over learned rules. Conflicts between Force Direct and Force Proxy block silent override and require manual resolution.'));

		const s = m.section(form.NamedSection, 'main', 'autoroute', _('Proxy Group & Policy'));

		const oGroup = s.option(form.Value, 'proxy_group', _('Target Proxy Group'),
			_('Must match an existing Mihomo proxy group without commas or quotes.'));
		oGroup.rmempty = false;

		const oForceDirect = s.option(form.DynamicList, 'force_direct', _('Force Direct FQDNs'));
		oForceDirect.placeholder = 'example.cn';

		const oForceProxy = s.option(form.DynamicList, 'force_proxy', _('Force Proxy FQDNs'));
		oForceProxy.placeholder = 'example.org';

		const oProtected = s.option(form.DynamicList, 'protected_groups', _('Protected Proxy Groups (Never Override)'));
		oProtected.placeholder = 'AI';

		return m.render();
	}
});
