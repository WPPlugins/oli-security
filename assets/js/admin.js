(function () {
	'use strict';

	function copyText(text, button, live) {
		var label = button.getAttribute('data-olisec-copied') || 'Copied';
		var original = button.textContent;
		function done() {
			button.textContent = label;
			if (live) {
				live.textContent = label;
			}
			window.setTimeout(function () {
				button.textContent = original;
				if (live) {
					live.textContent = '';
				}
			}, 3000);
		}
		if (navigator.clipboard && navigator.clipboard.writeText) {
			navigator.clipboard.writeText(text).then(done).catch(function () {
				fallbackCopy(text);
				done();
			});
			return;
		}
		fallbackCopy(text);
		done();
	}

	function fallbackCopy(text) {
		var code = document.querySelector('[data-olisec-login-url]');
		if (code) {
			var range = document.createRange();
			range.selectNodeContents(code);
			var sel = window.getSelection();
			sel.removeAllRanges();
			sel.addRange(range);
		}
		try {
			document.execCommand('copy');
		} catch (e) {
			/* ignore */
		}
	}

	document.addEventListener('click', function (event) {
		var button = event.target.closest('[data-olisec-copy]');
		if (!button) {
			return;
		}
		event.preventDefault();
		var selector = button.getAttribute('data-olisec-copy');
		var target = selector ? button.ownerDocument.querySelector(selector) : null;
		var text = target ? target.textContent.trim() : button.getAttribute('data-olisec-copy-text');
		if (!text) {
			return;
		}
		var live = document.getElementById('olisec-copy-live');
		copyText(text, button, live);
	});

	var slug = document.getElementById('olisec-hide_login_slug');
	var preview = document.getElementById('olisec-hide_login_preview');
	if (slug && preview && typeof olisecAdmin !== 'undefined') {
		function updatePreview() {
			var value = slug.value.trim();
			var saved = slug.getAttribute('data-olisec-saved') || '';
			if (value === saved) {
				preview.textContent = '';
				return;
			}
			if (!value || !/^[a-z0-9-]{4,50}$/.test(value) || value.charAt(0) === '-' || value.slice(-1) === '-' || value.indexOf('--') !== -1) {
				preview.textContent = '';
				return;
			}
			var url = olisecAdmin.homeUrl.replace(/\/?$/, '/') + value + (olisecAdmin.trailingSlash ? '/' : '');
			preview.innerHTML = olisecAdmin.fullUrlLabel.replace('%s', '<code data-olisec-login-url="preview">' + url.replace(/</g, '&lt;') + '</code>');
		}
		slug.addEventListener('input', function () {
			updatePreview();
			syncHideLoginConfirm();
		});
		updatePreview();
	}

	var hideLoginEnable = document.getElementById('olisec-hide_login_enabled');
	if (hideLoginEnable) {
		hideLoginEnable.addEventListener('change', syncHideLoginConfirm);
	}

	function syncHideLoginConfirm() {
		var enableBox = document.getElementById('olisec-hide_login_enabled');
		var slugField = document.getElementById('olisec-hide_login_slug');
		if (!enableBox || enableBox.disabled) {
			return;
		}
		var wasOn = enableBox.getAttribute('data-olisec-was') === '1';
		var saved = slugField ? slugField.getAttribute('data-olisec-saved') || '' : '';
		var turningOn = !wasOn && enableBox.checked;
		var changing = enableBox.checked && slugField && slugField.value.trim() !== saved;
		var row = document.getElementById('olisec-hide-login-confirm-row');
		var template = document.getElementById('olisec-hide-login-confirm-template');
		if (turningOn || changing) {
			if (row) {
				row.hidden = false;
				return;
			}
			if (!template || !slugField) {
				return;
			}
			var host = slugField.closest('tr');
			if (!host || !host.parentNode) {
				return;
			}
			host.insertAdjacentHTML('afterend', template.innerHTML.trim());
			return;
		}
		if (row && row.getAttribute('data-olisec-inserted') === '1' && row.parentNode) {
			row.parentNode.removeChild(row);
		}
	}

	var focusId = typeof olisecAdmin !== 'undefined' ? olisecAdmin.focusField : '';
	if (focusId) {
		var field = document.getElementById(focusId);
		if (field) {
			field.focus();
		}
	}

	var notice = document.getElementById('olisec-hide-login-success');
	if (notice) {
		notice.focus();
	}

	function watchNeedsConfirm(node) {
		var mode = node.getAttribute('data-olisec-watch');
		var was = node.getAttribute('data-olisec-was');
		if (!mode) {
			return false;
		}
		if (mode === 'off' || mode === 'role-remove') {
			return was === '1' && !node.checked;
		}
		if (mode === 'on') {
			return was === '0' && node.checked;
		}
		if (mode === 'alert-none') {
			return was !== 'none' && node.value === 'none';
		}
		if (mode === 'ban-duration') {
			var banNext = parseInt(node.value, 10);
			var banWas = parseInt(was, 10);
			if (isNaN(banNext) || isNaN(banWas)) {
				return false;
			}
			if (banWas === 0) {
				return banNext > 0;
			}
			if (banNext === 0) {
				return false;
			}
			return banNext < banWas;
		}
		if (mode === 'decrease' || mode === 'increase') {
			var next = parseInt(node.value, 10);
			var previous = parseInt(was, 10);
			if (isNaN(next) || isNaN(previous)) {
				return false;
			}
			return mode === 'decrease' ? next < previous : next > previous;
		}
		if (mode === 'list-add') {
			var previousLines = String(was).split(/\r?\n/);
			var nextLines = String(node.value).split(/\r?\n/);
			var seen = {};
			var n;
			for (n = 0; n < previousLines.length; n++) {
				seen[previousLines[n].replace(/^\s+|\s+$/g, '').toLowerCase()] = true;
			}
			for (n = 0; n < nextLines.length; n++) {
				var line = nextLines[n].replace(/^\s+|\s+$/g, '');
				if (line && !seen[line.toLowerCase()]) {
					return true;
				}
			}
			return false;
		}
		if (mode === 'ip-header') {
			return was === 'remote_addr' && node.value !== 'remote_addr';
		}
		if (mode === 'xmlrpc') {
			var rank = { full: 0, limited: 1, off: 2 };
			var nowRank = Object.prototype.hasOwnProperty.call(rank, node.value) ? rank[node.value] : 0;
			var wasRank = Object.prototype.hasOwnProperty.call(rank, was) ? rank[was] : 0;
			return nowRank > wasRank;
		}
		return false;
	}

	function syncReauth(form) {
		var row = form.querySelector('#olisec-reauth');
		if (!row) {
			return;
		}
		var needed = false;
		var nodes = form.querySelectorAll('[data-olisec-watch]');
		var i;
		for (i = 0; i < nodes.length; i++) {
			if (watchNeedsConfirm(nodes[i])) {
				needed = true;
				break;
			}
		}
		row.hidden = !needed;
	}

	document.addEventListener('change', function (event) {
		var form = event.target && event.target.closest ? event.target.closest('form') : null;
		if (form) {
			syncReauth(form);
		}
	});
	document.addEventListener('input', function (event) {
		var watch = event.target ? event.target.getAttribute('data-olisec-watch') : '';
		if (watch !== 'decrease' && watch !== 'increase' && watch !== 'ban-duration') {
			return;
		}
		var form = event.target.closest ? event.target.closest('form') : null;
		if (form) {
			syncReauth(form);
		}
	});

	var restToggle = document.getElementById('olisec-harden_rest_logged_in');
	var restWarn = document.getElementById('olisec-rest-logged-in-warning');
	if (restToggle && restWarn) {
		restToggle.addEventListener('change', function () {
			restWarn.hidden = !restToggle.checked;
		});
	}

	var reveal = document.getElementById('olisec-login-reveal');
	if (reveal) {
		reveal.addEventListener('click', function () {
			var visible = document.getElementById('olisec-login-address');
			var secret = document.querySelector('[data-olisec-login-url="active"]');
			if (!visible || !secret) {
				return;
			}
			var shown = reveal.getAttribute('aria-pressed') === 'true';
			if (shown) {
				visible.textContent = visible.getAttribute('data-olisec-mask') || '';
				visible.setAttribute('aria-hidden', 'true');
				reveal.setAttribute('aria-pressed', 'false');
				reveal.textContent = reveal.getAttribute('data-olisec-show') || '';
			} else {
				visible.textContent = secret.textContent.trim();
				visible.removeAttribute('aria-hidden');
				reveal.setAttribute('aria-pressed', 'true');
				reveal.textContent = reveal.getAttribute('data-olisec-hide') || '';
			}
			reveal.focus();
		});
	}

	var keyForm = document.getElementById('olisec-key-setup-form');
	if (keyForm) {
		keyForm.addEventListener('submit', function () {
			var button = keyForm.querySelector('[type="submit"]');
			if (button) {
				button.disabled = true;
			}
		});
	}

	var focusTarget = document.querySelector('[data-olisec-focus="1"]');
	if (focusTarget && focusTarget.focus) {
		focusTarget.focus();
	}
})();
