// Member table of the group page: sorting by a click on a column header and
// the quick search. Works on the rows the server rendered (one per direct
// member): sort keys come from data-sort, the searched text from
// data-search. Text is only read and set as text, never as HTML.
(function () {
  'use strict';

  // Natural order: numbers by value (10.0.0.9 before 10.0.0.10), case ignored
  const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: 'base' });

  function cellKey(row, index) {
    const cell = row.cells[index];
    if (!cell) {
      return '';
    }
    return cell.dataset.sort !== undefined ? cell.dataset.sort : cell.textContent.trim();
  }

  function setUp(container) {
    const table = container.querySelector('table');
    const tbody = table && table.tBodies[0];
    if (!tbody || container.dataset.fwmReady) {
      return;
    }
    container.dataset.fwmReady = '1';

    const emptyRow = tbody.querySelector('[data-fwm-members-empty]');
    const rows = Array.from(tbody.rows).filter((row) => row !== emptyRow);
    const searchTexts = rows.map((row) => (row.dataset.search || '').toLocaleLowerCase());

    // Sorting
    const headers = Array.from(table.tHead.rows[0].cells);
    let sortIndex = null;
    let ascending = true;

    // Sort keys per column, read from the cells once
    const keys = {};

    function sort(index) {
      ascending = index === sortIndex ? !ascending : true;
      sortIndex = index;
      const direction = ascending ? 1 : -1;
      if (!keys[index]) {
        keys[index] = rows.map((row) => cellKey(row, index));
      }
      const columnKeys = keys[index];
      const order = rows.map((row, position) => position);
      order.sort((a, b) => collator.compare(columnKeys[a], columnKeys[b]) * direction || a - b);
      // Move all rows at once, before the "no matching members" row
      const fragment = document.createDocumentFragment();
      order.forEach((position) => fragment.appendChild(rows[position]));
      tbody.insertBefore(fragment, emptyRow);
      headers.forEach((header, i) => {
        header.classList.toggle('asc', i === index && ascending);
        header.classList.toggle('desc', i === index && !ascending);
        header.setAttribute('aria-sort', i === index ? (ascending ? 'ascending' : 'descending') : 'none');
      });
    }

    headers.forEach((header, index) => {
      const link = header.querySelector('[data-fwm-members-sort]');
      if (link) {
        link.addEventListener('click', (event) => {
          event.preventDefault();
          sort(index);
        });
      }
    });

    // Quick search
    const search = container.querySelector('[data-fwm-members-search]');
    const clear = container.querySelector('[data-fwm-members-clear]');
    const count = container.querySelector('[data-fwm-members-count]');
    if (!search) {
      return;
    }

    function filter() {
      const query = search.value.trim().toLocaleLowerCase();
      let shown = 0;
      rows.forEach((row, position) => {
        const match = !query || searchTexts[position].includes(query);
        row.hidden = !match;
        if (match) {
          shown += 1;
        }
      });
      if (emptyRow) {
        emptyRow.hidden = shown > 0;
      }
      if (clear) {
        clear.classList.toggle('invisible', !search.value);
      }
      if (count) {
        count.textContent = query
          ? (count.dataset.template || '')
            .replace('__shown__', String(shown))
            .replace('__total__', String(rows.length))
          : '';
      }
    }

    search.addEventListener('input', filter);
    // Enter must not submit anything
    search.addEventListener('keydown', (event) => {
      if (event.key === 'Enter') {
        event.preventDefault();
      }
    });
    if (clear) {
      clear.addEventListener('click', (event) => {
        event.preventDefault();
        search.value = '';
        filter();
        search.focus();
      });
    }
    // The browser may restore the search text when the page is reopened
    filter();
  }

  function setUpAll() {
    document.querySelectorAll('[data-fwm-members]').forEach(setUp);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', setUpAll);
  } else {
    setUpAll();
  }
})();
