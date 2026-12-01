(function ($) {
	'use strict';

	var cfg = window.cokama_shAdmin || {};

	function str(key) {
		return (cfg.strings && cfg.strings[key]) || '';
	}

	function showError(message) {
		var el = document.getElementById('cokama-sh-error');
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
		var el = document.getElementById('cokama-sh-error');
		if (!el) {
			return;
		}
		el.hidden = true;
		el.innerHTML = '';
	}

	function isExpiredSession(jqXHR) {
		if (!jqXHR) {
			return false;
		}
		if (jqXHR.status === 403) {
			return true;
		}
		return typeof jqXHR.responseText === 'string' && jqXHR.responseText.trim() === '-1';
	}

	function failMessage(jqXHR, textStatus) {
		if (isExpiredSession(jqXHR)) {
			return str('nonceFailed') || str('ajaxFailed');
		}
		if (jqXHR && jqXHR.status === 500) {
			return str('server') || str('ajaxFailed');
		}
		if (textStatus === 'timeout') {
			return str('timeout') || str('ajaxFailed');
		}
		if (jqXHR && jqXHR.responseJSON && jqXHR.responseJSON.data && jqXHR.responseJSON.data.message) {
			return jqXHR.responseJSON.data.message;
		}
		return str('ajaxFailed');
	}

	function esc(s) {
		return String(s).replace(/[&<>"']/g, function (c) {
			return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
		});
	}

	function gradeLabel(g) {
		if (g === 'good') {
			return str('good');
		}
		if (g === 'needs_attention') {
			return str('needsAttention');
		}
		if (g === 'missing') {
			return str('missing');
		}
		return str('couldntTest');
	}

	function contextCell(ctx) {
		if (!ctx) {
			return esc(str('couldntTest'));
		}
		var label = gradeLabel(ctx.grade);
		if (ctx.why) {
			return esc(label) + '<br /><span class="description">' + esc(ctx.why) + '</span>';
		}
		return esc(label);
	}

	function renderCheck(check) {
		var box = document.getElementById('cokama-sh-results');
		if (!box) {
			return;
		}
		var html = '';
		if (!check.loopback_ok) {
			html += '<div class="notice notice-error"><p><strong>' + esc(str('loopbackBanner')) + '</strong> ' + esc(check.loopback_err || '') + ' ' + esc(str('loopbackHelp')) + '</p></div>';
		}
		html += '<table class="widefat striped"><thead><tr><th>' + esc(str('header')) + '</th><th>' + esc(str('home')) + '</th><th>' + esc(str('login')) + '</th><th>' + esc(str('admin')) + '</th><th>' + esc(str('why')) + '</th></tr></thead><tbody>';
		Object.keys(check.headers || {}).forEach(function (id) {
			var row = check.headers[id];
			var ctx = row.contexts || {};
			html += '<tr><td>' + esc(row.name) + '</td><td>' + contextCell(ctx.home) + '</td><td>' + contextCell(ctx.login) + '</td><td>' + contextCell(ctx.admin) + '</td><td>' + esc(row.why || '') + '</td></tr>';
		});
		html += '</tbody></table>';
		html += '<h2>' + esc(str('leaks')) + '</h2><table class="widefat striped"><tbody>';
		Object.keys(check.leaks || {}).forEach(function (id) {
			var row = check.leaks[id];
			html += '<tr><td>' + esc(row.name) + '</td><td>' + esc(gradeLabel(row.grade)) + '</td><td>' + esc(row.value || '') + '</td><td>' + esc(row.why || '') + '</td></tr>';
		});
		html += '</tbody></table>';
		var ssl = check.ssl || {};
		var yesNo = ssl.home_https ? str('yes') : str('no');
		html += '<h2>' + esc(str('https')) + '</h2><p>' + esc(str('httpsYesNo').replace('%s', yesNo)) + '</p>';
		(ssl.redirects || []).forEach(function (r) {
			html += '<p>' + esc(r.url) + ' → ' + esc(r.location || r.error || '') + ' (' + esc(gradeLabel(r.grade)) + ')</p>';
		});
		var cert = ssl.cert || {};
		if (cert.grade === 'couldnt_test' || cert.error) {
			html += '<div class="notice notice-error"><p>' + esc(str('certificate')) + ': ' + esc(str('couldntTest')) + '. ' + esc(cert.error || cert.why || '') + '</p></div>';
		} else {
			html += '<p>' + esc(
				str('issuerDays')
					.replace('%1$s', cert.issuer || '')
					.replace('%2$s', String(cert.days_left))
					.replace('%3$s', cert.why || '')
			) + '</p>';
		}
		var mixed = ssl.mixed || {};
		var mixedShown;
		if (mixed.grade === 'couldnt_test') {
			mixedShown = str('couldntTest') + (mixed.why ? '. ' + mixed.why : '');
		} else if (typeof mixed.count === 'number') {
			mixedShown = String(mixed.count);
		} else {
			mixedShown = str('couldntTest');
		}
		html += '<p>' + esc(str('mixed').replace('%s', mixedShown)) + '</p>';
		if (mixed.samples && mixed.samples.length) {
			html += '<ol>';
			mixed.samples.forEach(function (u) {
				html += '<li><code>' + esc(u) + '</code></li>';
			});
			html += '</ol>';
		}
		html += '<h2>' + esc(str('wouldSend')) + '</h2><pre>' + esc((check.would_send || []).join('\n') || str('none')) + '</pre>';
		box.innerHTML = html;
	}

	$(function () {
		$('#cokama-sh-run').on('click', function () {
			hideError();
			$.ajax({
				url: cfg.ajaxUrl,
				method: 'POST',
				timeout: 30000,
				data: { action: 'cokama_sh_do_check', nonce: cfg.nonce }
			})
				.done(function (res) {
					if (!res || !res.success) {
						showError((res && res.data && res.data.message) || str('ajaxFailed'));
						return;
					}
					renderCheck(res.data.check || {});
					var ta = document.getElementById('cokama-sh-report');
					var copy = document.getElementById('cokama-sh-copy');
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

		$('#cokama-sh-copy').on('click', function () {
			var ta = document.getElementById('cokama-sh-report');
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

		$('#cokama-sh-suggest-csp').on('click', function () {
			hideError();
			$.ajax({
				url: cfg.ajaxUrl,
				method: 'POST',
				timeout: 30000,
				data: { action: 'cokama_sh_suggest_csp', nonce: cfg.nonce }
			})
				.done(function (res) {
					if (!res || !res.success || !res.data || !res.data.policy) {
						showError((res && res.data && res.data.message) || str('suggestFailed'));
						return;
					}
					var input = $('#cokama-sh-set-form input[data-header="Content-Security-Policy-Report-Only"]');
					input.val(res.data.policy).trigger('input');
				})
				.fail(function (jqXHR, textStatus) {
					showError(failMessage(jqXHR, textStatus));
				});
		});

		$('#cokama-sh-set-form').on('change input', 'input', function () {
			var lines = [];
			$('#cokama-sh-set-form tbody tr').each(function () {
				var on = $(this).find('td:first input[type="checkbox"]').first().is(':checked');
				if (!on) {
					return;
				}
				var field = $(this).find('input[type="text"]');
				var http = field.attr('data-header') || $(this).find('strong').text();
				lines.push(http + ': ' + field.val());
			});
			var pre = document.getElementById('cokama-sh-preview');
			if (pre) {
				pre.textContent = lines.length ? lines.join('\n') : str('none');
			}
		});
	});
})(window.jQuery);
