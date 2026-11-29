(function ($) {
	'use strict';

	var cfg = window.iwieshAdmin || {};

	function showError(message) {
		var el = document.getElementById('iwiesh-error');
		if (!el) {
			return;
		}
		el.hidden = false;
		el.className = 'notice notice-error';
		el.innerHTML = '';
		var p = document.createElement('p');
		p.textContent = message;
		el.appendChild(p);
	}

	function hideError() {
		var el = document.getElementById('iwiesh-error');
		if (!el) {
			return;
		}
		el.hidden = true;
		el.innerHTML = '';
	}

	function failMessage(jqXHR, textStatus) {
		var strings = cfg.strings || {};
		if (jqXHR && (jqXHR.status === 403 || (jqXHR.responseText && jqXHR.responseText.indexOf('-1') !== -1))) {
			return strings.nonceFailed || strings.ajaxFailed;
		}
		if (jqXHR && jqXHR.status === 500) {
			return strings.server || strings.ajaxFailed;
		}
		if (textStatus === 'timeout') {
			return strings.timeout || strings.ajaxFailed;
		}
		if (jqXHR && jqXHR.responseJSON && jqXHR.responseJSON.data && jqXHR.responseJSON.data.message) {
			return jqXHR.responseJSON.data.message;
		}
		return strings.ajaxFailed;
	}

	function esc(s) {
		return String(s).replace(/[&<>"']/g, function (c) {
			return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
		});
	}

	function gradeLabel(g) {
		if (g === 'good') {
			return 'Good';
		}
		if (g === 'needs_attention') {
			return 'Needs attention';
		}
		if (g === 'missing') {
			return 'Missing';
		}
		return "Couldn't test";
	}

	function renderCheck(check) {
		var box = document.getElementById('iwiesh-results');
		if (!box) {
			return;
		}
		var html = '';
		if (!check.loopback_ok) {
			html += '<div class="notice notice-error"><p><strong>Couldn\'t test the live response.</strong> ' + esc(check.loopback_err || '') + ' Check that WordPress can request its own URL (loopback). The table below still shows what this plugin would send.</p></div>';
		}
		html += '<table class="widefat striped"><thead><tr><th>Header</th><th>Grade</th><th>Value seen</th><th>Why</th></tr></thead><tbody>';
		Object.keys(check.headers || {}).forEach(function (id) {
			var row = check.headers[id];
			html += '<tr><td>' + esc(row.name) + '</td><td>' + esc(gradeLabel(row.grade)) + '</td><td><code>' + esc(row.value || '') + '</code></td><td>' + esc(row.why || '') + '</td></tr>';
		});
		html += '</tbody></table>';
		html += '<h2>Information leaks</h2><table class="widefat striped"><tbody>';
		Object.keys(check.leaks || {}).forEach(function (id) {
			var row = check.leaks[id];
			html += '<tr><td>' + esc(row.name) + '</td><td>' + esc(gradeLabel(row.grade)) + '</td><td>' + esc(row.value || '') + '</td><td>' + esc(row.why || '') + '</td></tr>';
		});
		html += '</tbody></table>';
		var ssl = check.ssl || {};
		html += '<h2>HTTPS</h2><p>Home and Site URL use HTTPS: ' + (ssl.home_https ? 'yes' : 'no') + '</p>';
		(ssl.redirects || []).forEach(function (r) {
			html += '<p>' + esc(r.url) + ' → ' + esc(r.location || r.error || '') + ' (' + esc(gradeLabel(r.grade)) + ')</p>';
		});
		var cert = ssl.cert || {};
		if (cert.error) {
			html += '<div class="notice notice-error"><p>Certificate: Couldn\'t test. ' + esc(cert.error) + '</p></div>';
		} else {
			html += '<p>Issuer: ' + esc(cert.issuer || '') + '. Days left: ' + esc(cert.days_left) + '. ' + esc(cert.why || '') + '</p>';
		}
		var mixed = ssl.mixed || {};
		html += '<p>Mixed content on the home page: ' + esc(mixed.count || 0) + '</p>';
		if (mixed.samples && mixed.samples.length) {
			html += '<ol>';
			mixed.samples.forEach(function (u) {
				html += '<li><code>' + esc(u) + '</code></li>';
			});
			html += '</ol>';
		}
		html += '<h2>What this plugin would send</h2><pre>' + esc((check.would_send || []).join('\n') || '(none)') + '</pre>';
		box.innerHTML = html;
	}

	$(function () {
		$('#iwiesh-run').on('click', function () {
			hideError();
			$.ajax({
				url: cfg.ajaxUrl,
				method: 'POST',
				timeout: 30000,
				data: { action: 'iwiesh_run_check', nonce: cfg.nonce }
			})
				.done(function (res) {
					if (!res || !res.success) {
						showError((res && res.data && res.data.message) || (cfg.strings && cfg.strings.ajaxFailed) || '');
						return;
					}
					renderCheck(res.data.check || {});
					var ta = document.getElementById('iwiesh-report');
					var copy = document.getElementById('iwiesh-copy');
					if (ta) {
						ta.value = res.data.report || '';
						ta.hidden = false;
					}
					if (copy) {
						copy.hidden = false;
					}
				})
				.fail(function (jqXHR, textStatus) {
					showError(failMessage(jqXHR, textStatus));
				});
		});

		$('#iwiesh-copy').on('click', function () {
			var ta = document.getElementById('iwiesh-report');
			if (!ta) {
				return;
			}
			ta.select();
			if (navigator.clipboard && navigator.clipboard.writeText) {
				navigator.clipboard.writeText(ta.value);
			} else {
				document.execCommand('copy');
			}
		});

		$('#iwiesh-set-form').on('change input', 'input', function () {
			var lines = [];
			$('#iwiesh-set-form tbody tr').each(function () {
				var on = $(this).find('input[type="checkbox"]').first().is(':checked');
				if (!on) {
					return;
				}
				var label = $(this).find('strong').text();
				var val = $(this).find('input[type="text"]').val();
				lines.push(label + ': ' + val);
			});
			var pre = document.getElementById('iwiesh-preview');
			if (pre) {
				pre.textContent = lines.length ? lines.join('\n') : '(none. Nothing is switched on.)';
			}
		});
	});
})(window.jQuery);
