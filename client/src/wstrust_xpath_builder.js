// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

// File: wstrust_xpath_builder.js
//
// ---------------------------------------------------------------------------
// THE XPATH BUILDER DIALOG on wstrust_tools.html, ported from the iya-sts
// admin console's WS-Trust tab (admin-ui/web_wstrust_protection.ts there).
// A sample message is drawn as a tree of elements; clicking one writes the
// expression that names it (wstrust_protection.js pathFor()), the match
// count is what the page's own evaluator selects in the sample, and the
// collected list is added to the field the dialog was opened for — one of
// the four maps, or the recipient expression, which takes exactly one.
//
// The model (the sample, the tree, the expressions, the list rules) is all
// in wstrust_protection.js and tested in node; this file is the DOM.
//
// STABLE IDS, FOR A SCRIPT THAT DRIVES IT (a recorded walkthrough clicks by
// CSS selector and waits on JavaScript expressions):
//
//   wst_xpath_open_<field>   the button beside each target field
//   wst_xpath_dialog         the dialog (class wst-xpath-open while shown)
//   wst_xpath_target         the name of the field it was opened for
//   wst_xpath_sample         the sample message
//   wst_xpath_use_sample     the SOAP 1.2 WS-Trust 1.4 Issue sample
//   wst_xpath_use_request    the request just built on this page
//   wst_xpath_use_response   the last response (from the response page)
//   wst_xpath_parse          draw the tree from the sample
//   wst_xpath_tree           the tree; each element is a button
//                            #wst_xpath_node_<n>, data-xpath-node="<n>",
//                            data-xpath-name="<prefix:local as written>"
//   wst_xpath_expression     the expression (editable)
//   wst_xpath_matches        the match count (data-count="<n>", or
//                            data-count="error")
//   wst_xpath_collect        add the expression to the list
//   wst_xpath_list           the list; each row #wst_xpath_list_item_<i>,
//                            its remove button #wst_xpath_list_remove_<i>
//   wst_xpath_add            add the list to the field
//   wst_xpath_status         what the last action did
//   wst_xpath_close          close the dialog
//
// The dialog is a fixed panel sized to the viewport; the tree scrolls inside
// it, never the page, so it reads at 1280x800.
// ---------------------------------------------------------------------------

var bunyan = require("bunyan");
var wp = require("./wstrust_protection");

var log = bunyan.createLogger({
  name: "wstrust_xpath_builder",
  level: (function () {
    try {
      return require(process.env.CONFIG_FILE).logLevel || "info";
    } catch (e) {
      return "info";
    }
  })()
});

// The labels of the fields the dialog may fill.
var FIELD_LABELS = {
  wst_sign_request_elements: 'Request signing map',
  wst_encrypt_request_elements: 'Request encryption map',
  wst_expect_sign_response_elements: 'Expected response signing map',
  wst_expect_encrypt_response_elements: 'Expected response encryption map',
  wst_expect_recipient_xpath: 'Expected recipient certificate expression'
};

var state = {
  field: '',
  list: [],
  nodes: [],
  doc: null,
  hooks: null
};

function byId(id) {
  log.debug("Entering byId().");
  log.debug("Leaving byId().");
  return document.getElementById(id);
}

function say(text) {
  log.debug("Entering say().");
  var status = byId('wst_xpath_status');
  if (status) {
    status.textContent = text;
  }
  log.debug("Leaving say().");
}

// Draw the list with a remove button per row.
function drawList() {
  log.debug("Entering drawList().");
  var holder = byId('wst_xpath_list');
  if (!holder) {
    log.debug("Leaving drawList(). No list.");
    return;
  }
  while (holder.firstChild) {
    holder.removeChild(holder.firstChild);
  }
  state.list.forEach(function (expr, i) {
    var row = document.createElement('li');
    row.id = 'wst_xpath_list_item_' + i;
    row.setAttribute('data-xpath-item', String(i));
    var code = document.createElement('code');
    code.textContent = expr;
    var remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'saml-copy';
    remove.id = 'wst_xpath_list_remove_' + i;
    remove.textContent = 'Remove';
    remove.addEventListener('click', function () {
      removeFromList(i);
    });
    row.appendChild(code);
    row.appendChild(document.createTextNode(' '));
    row.appendChild(remove);
    holder.appendChild(row);
  });
  holder.setAttribute('data-count', String(state.list.length));
  var add = byId('wst_xpath_add');
  if (add) {
    add.disabled = !state.list.length;
  }
  log.debug("Leaving drawList().");
}

// The match count for the expression box, against the parsed sample.
function count() {
  log.debug("Entering count().");
  var out = byId('wst_xpath_matches');
  var expr = (byId('wst_xpath_expression') || {}).value || '';
  if (!out) {
    log.debug("Leaving count(). No box.");
    return;
  }
  if (!expr.trim()) {
    out.textContent = '';
    out.setAttribute('data-count', '');
    log.debug("Leaving count(). Empty.");
    return;
  }
  if (!state.doc) {
    out.textContent = 'Show the tree to count matches.';
    out.setAttribute('data-count', '');
    log.debug("Leaving count(). No sample.");
    return;
  }
  var r = wp.matchCount(state.doc, expr);
  if (r.error) {
    out.textContent = 'Not in the subset: ' + r.error;
    out.setAttribute('data-count', 'error');
  } else {
    out.textContent = r.count + ' match' + (r.count === 1 ? '' : 'es') +
      ' in the sample';
    out.setAttribute('data-count', String(r.count));
  }
  log.debug("Leaving count().");
}

// Draw the tree from the sample.
function parse() {
  log.debug("Entering parse().");
  var tree = byId('wst_xpath_tree');
  var model = wp.nodesOf((byId('wst_xpath_sample') || {}).value || '');
  if (model.error) {
    state.doc = null;
    state.nodes = [];
    if (tree) {
      tree.innerHTML = '';
      tree.setAttribute('data-count', '0');
    }
    say(model.error);
    count();
    log.debug("Leaving parse(). Not XML.");
    return false;
  }
  state.doc = model.doc;
  state.nodes = model.nodes;
  if (tree) {
    // treeHtml() escapes every name and expression it writes.
    tree.innerHTML = wp.treeHtml(model.nodes);
    tree.setAttribute('data-count', String(model.nodes.length));
  }
  say(model.nodes.length + ' element(s)' + (model.truncated
    ? ' (the first ' + wp.MOST_TREE_NODES + ' — the sample is larger)'
    : '') + '. Click one to write its expression.');
  count();
  log.debug("Leaving parse().");
  return false;
}

// A tree node clicked: its expression, and its count.
function pickNode(index) {
  log.debug("Entering pickNode().");
  var node = state.nodes[Number(index)];
  if (!node) {
    log.debug("Leaving pickNode(). No such node.");
    return false;
  }
  var box = byId('wst_xpath_expression');
  if (!node.path) {
    say('No expression in the subset names ' + node.name + ' (a name or ' +
        'namespace holding an apostrophe).');
    log.debug("Leaving pickNode(). Not writable.");
    return false;
  }
  if (box) {
    box.value = node.path;
  }
  var buttons = document.querySelectorAll('#wst_xpath_tree .wst-xpath-node');
  for (var i = 0; i < buttons.length; i++) {
    buttons[i].classList.toggle('wst-xpath-picked',
      buttons[i].getAttribute('data-xpath-node') === String(index));
  }
  count();
  say('Expression written for ' + node.name + '.');
  log.debug("Leaving pickNode().");
  return false;
}

function useText(text, what) {
  log.debug("Entering useText().");
  var sample = byId('wst_xpath_sample');
  if (!text) {
    say('There is no ' + what + ' to use.');
    log.debug("Leaving useText(). Nothing.");
    return false;
  }
  if (sample) {
    sample.value = text;
  }
  parse();
  log.debug("Leaving useText().");
  return false;
}

function useSample() {
  log.debug("Entering useSample().");
  log.debug("Leaving useSample().");
  return useText(wp.SAMPLE, 'sample');
}

function useRequest() {
  log.debug("Entering useRequest().");
  var hooks = state.hooks || {};
  log.debug("Leaving useRequest().");
  return useText(hooks.requestXml ? hooks.requestXml() : '',
                 'request built on this page');
}

function useResponse() {
  log.debug("Entering useResponse().");
  var hooks = state.hooks || {};
  log.debug("Leaving useResponse().");
  return useText(hooks.lastResponseXml ? hooks.lastResponseXml() : '',
                 'last response (send a request first)');
}

// Add the expression box to the list, once.
function collect() {
  log.debug("Entering collect().");
  var expr = ((byId('wst_xpath_expression') || {}).value || '').trim();
  if (!expr) {
    say('Write or pick an expression first.');
    log.debug("Leaving collect(). Empty.");
    return false;
  }
  var compiled = wp.compile(expr);
  if (!compiled.ok) {
    say('Not added: ' + compiled.error);
    log.debug("Leaving collect(). Refused.");
    return false;
  }
  var before = state.list.length;
  state.list = wp.listAdd(state.list, expr);
  drawList();
  say(state.list.length > before ? 'Added to the list.'
                                 : 'Already in the list.');
  log.debug("Leaving collect().");
  return false;
}

function removeFromList(index) {
  log.debug("Entering removeFromList().");
  state.list = wp.listRemove(state.list, Number(index));
  drawList();
  say('Removed from the list.');
  log.debug("Leaving removeFromList().");
  return false;
}

// Add the list to the field the dialog was opened for.
function addToField() {
  log.debug("Entering addToField().");
  var hooks = state.hooks || {};
  if (!state.list.length) {
    say('The list is empty.');
    log.debug("Leaving addToField(). Empty.");
    return false;
  }
  var message = hooks.apply ? hooks.apply(state.field, state.list.slice())
    : '';
  if (message && message.ok === false) {
    say(message.text);
    log.debug("Leaving addToField(). Refused.");
    return false;
  }
  // As the iya-sts console's builder does: once the list is in the field,
  // the dialog closes and the field says what was added (its own status
  // line, wst_xpath_added_<field>), so the page is not left under a modal
  // the reader has no more use for.
  var text = (message && message.text) || 'Added.';
  say(text);
  var field = state.field;
  close();
  var added = byId('wst_xpath_added_' + field);
  if (added) {
    added.textContent = 'XPath builder: ' + text;
    added.classList.remove('saml-hidden');
  }
  log.debug("Leaving addToField().");
  return false;
}

// Open the dialog for one field. The sample is kept between openings; the
// list starts empty for each field.
function open(field) {
  log.debug("Entering open(). " + field);
  var dialog = byId('wst_xpath_dialog');
  state.field = field;
  state.list = [];
  var target = byId('wst_xpath_target');
  if (target) {
    target.textContent = FIELD_LABELS[field] || field;
    target.setAttribute('data-field', field);
  }
  var sample = byId('wst_xpath_sample');
  if (sample && !sample.value.trim()) {
    sample.value = wp.SAMPLE;
  }
  if (dialog) {
    dialog.classList.add('wst-xpath-open');
    dialog.setAttribute('aria-hidden', 'false');
    dialog.setAttribute('data-field', field);
  }
  drawList();
  parse();
  if (field === wp.RECIPIENT_FIELD) {
    say('The recipient takes ONE expression: the request element whose ' +
        'certificate the response should be encrypted to.');
  }
  log.debug("Leaving open().");
  return false;
}

function close() {
  log.debug("Entering close().");
  var dialog = byId('wst_xpath_dialog');
  if (dialog) {
    dialog.classList.remove('wst-xpath-open');
    dialog.setAttribute('aria-hidden', 'true');
  }
  log.debug("Leaving close().");
  return false;
}

// Wire the dialog once the page has loaded. `hooks`: requestXml(),
// lastResponseXml(), apply(field, list) → { ok, text }.
function install(hooks) {
  log.debug("Entering install().");
  state.hooks = hooks || {};
  var on = function (id, fn) {
    var e = byId(id);
    if (e) {
      e.addEventListener('click', function (ev) {
        ev.preventDefault();
        fn();
      });
    }
  };
  var openers = document.querySelectorAll('[data-xpath-target]');
  for (var i = 0; i < openers.length; i++) {
    (function (button) {
      button.addEventListener('click', function (ev) {
        ev.preventDefault();
        open(button.getAttribute('data-xpath-target'));
      });
    })(openers[i]);
  }
  on('wst_xpath_close', close);
  on('wst_xpath_use_sample', useSample);
  on('wst_xpath_use_request', useRequest);
  on('wst_xpath_use_response', useResponse);
  on('wst_xpath_parse', parse);
  on('wst_xpath_collect', collect);
  on('wst_xpath_add', addToField);
  var tree = byId('wst_xpath_tree');
  if (tree) {
    tree.addEventListener('click', function (ev) {
      var t = ev.target && ev.target.closest ?
        ev.target.closest('[data-xpath-node]') : null;
      if (t) {
        ev.preventDefault();
        pickNode(t.getAttribute('data-xpath-node'));
      }
    });
  }
  var box = byId('wst_xpath_expression');
  if (box) {
    box.addEventListener('input', count);
  }
  document.addEventListener('keydown', function (ev) {
    var dialog = byId('wst_xpath_dialog');
    if (ev.key === 'Escape' && dialog &&
        dialog.classList.contains('wst-xpath-open')) {
      close();
    }
  });
  log.debug("Leaving install().");
}

module.exports = {
  FIELD_LABELS: FIELD_LABELS,
  install: install,
  open: open,
  close: close,
  parse: parse,
  pickNode: pickNode,
  useSample: useSample,
  useRequest: useRequest,
  useResponse: useResponse,
  collect: collect,
  removeFromList: removeFromList,
  addToField: addToField
};
