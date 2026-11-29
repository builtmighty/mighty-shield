/**
 * MightyShield admin UI behavior.
 *
 * - Theme toggle (persisted per user via admin-ajax).
 * - Logs event-detail drawer.
 * - Logs bulk selection (select-all + count).
 *
 * @package MightyShield
 * @since   1.5.0
 */
( function() {

    'use strict';

    var cfg = window.mshieldAdmin || {};

    // wp.i18n is a declared dependency, so it is always here; the fallbacks
    // only keep the page working if something dequeues it.
    var i18n    = ( window.wp && window.wp.i18n ) || {};
    var __      = i18n.__      || function( s ) { return s; };
    var _n      = i18n._n      || function( s, p, n ) { return n === 1 ? s : p; };
    var sprintf = i18n.sprintf || function( f ) {
        var a = Array.prototype.slice.call( arguments, 1 ), i = 0;
        return f.replace( /%(\d+)\$[sd]|%[sd]|%%/g, function( m, p ) {
            if ( m === '%%' ) return '%';
            return String( p ? a[ parseInt( p, 10 ) - 1 ] : a[ i++ ] );
        } );
    };

    function ready( fn ) {
        if ( document.readyState !== 'loading' ) { fn(); }
        else { document.addEventListener( 'DOMContentLoaded', fn ); }
    }

    /* ---------- Theme toggle ---------- */
    // Cycles System -> Light -> Dark -> System. "System" follows the OS via
    // prefers-color-scheme in the CSS; Light/Dark are explicit overrides.
    var THEME_ICONS = {
        system: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="4" width="18" height="12" rx="2"></rect><path d="M8 20h8M12 16v4"></path></svg>',
        light:  '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="4"></circle><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"></path></svg>',
        dark:   '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"></path></svg>'
    };
    var THEME_LABELS = { system: __( 'System', 'mighty-shield' ), light: __( 'Light', 'mighty-shield' ), dark: __( 'Dark', 'mighty-shield' ) };
    // Light is the default, so the cycle starts there: Light -> Dark ->
    // System -> Light. See admin_page::current_theme() for why.
    var THEME_NEXT   = { light: 'dark', dark: 'system', system: 'light' };

    function syncBody( mode ) {
        document.body.classList.remove( 'mshield-theme-dark', 'mshield-theme-system' );
        if ( mode === 'dark' ) { document.body.classList.add( 'mshield-theme-dark' ); }
        else if ( mode === 'system' ) { document.body.classList.add( 'mshield-theme-system' ); }
    }

    function initTheme() {
        var app    = document.querySelector( '.mshield-app' );
        var toggle = document.getElementById( 'mshield-theme-toggle' );
        // Only where the toggle lives. The order panel carries the app class
        // inside WooCommerce's own screen, and syncing there painted the
        // whole order page dark behind its white boxes.
        if ( ! app || ! toggle ) return;

        syncBody( app.getAttribute( 'data-theme' ) );

        toggle.addEventListener( 'click', function() {
            var next = THEME_NEXT[ app.getAttribute( 'data-theme' ) ] || 'dark';
            app.setAttribute( 'data-theme', next );
            syncBody( next );

            var icon = toggle.querySelector( '.ms-theme-icon' );
            if ( icon && THEME_ICONS[ next ] ) icon.innerHTML = THEME_ICONS[ next ];
            var label = toggle.querySelector( '.ms-theme-label' );
            if ( label ) label.textContent = THEME_LABELS[ next ];

            if ( ! cfg.ajaxUrl ) return;
            var body = new URLSearchParams();
            body.set( 'action', 'mshield_set_theme' );
            body.set( 'nonce', cfg.themeNonce || '' );
            body.set( 'theme', next );
            fetch( cfg.ajaxUrl, { method:'POST', credentials:'same-origin', headers:{ 'Content-Type':'application/x-www-form-urlencoded' }, body: body.toString() } );
        } );
    }

    /* ---------- Logs drawer ---------- */
    function initDrawer() {
        var mount = document.getElementById( 'mshield-drawer-root' );
        if ( ! mount ) return;

        function esc( s ) {
            return String( s == null ? '' : s ).replace( /[&<>"']/g, function( c ) {
                return { '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c];
            } );
        }

        var pillClass = { blocked:'is-blocked', rate_limited:'is-rate', flagged:'is-flag', exempt:'is-exempt', allowed:'is-ok', degraded:'is-muted' };
        var current = null, currentRow = null;

        function ipIntelHtml( d ) {
            var head = '<div class="mshield-eyebrow">' + esc( __( 'IP location', 'mighty-shield' ) ) + '</div>';
            var ip = d.ipData;
            if ( ip && ip.status === 'success' ) {
                var loc = [ ip.city, ip.region, ip.country ].filter( Boolean ).join( ', ' );
                return '<div class="mshield-ipintel" id="mshield-ipintel">' + head +
                    '<div class="mshield-kv">' +
                        '<span class="k">' + esc( __( 'Location', 'mighty-shield' ) ) + '</span><span>' + esc( loc || '—' ) + '</span>' +
                        '<span class="k">' + esc( __( 'Organization', 'mighty-shield' ) ) + '</span><span>' + esc( ip.org || '—' ) + '</span>' +
                    '</div></div>';
            }
            if ( ip && ip.status && ip.status !== 'success' ) {
                return '<div class="mshield-ipintel" id="mshield-ipintel">' + head +
                    '<p style="margin:0;color:var(--fg-3);font-size:13px">' + esc( __( 'No location data available for this IP.', 'mighty-shield' ) ) + '</p></div>';
            }
            return '<div class="mshield-ipintel" id="mshield-ipintel">' + head +
                '<button type="button" class="mshield-btn is-small" data-getip>' + esc( __( 'Get IP', 'mighty-shield' ) ) + '</button></div>';
        }

        function rowData( row ) {
            var d = {};
            try { d = JSON.parse( row.getAttribute( 'data-event' ) || '{}' ); } catch ( e ) { d = {}; }
            return d;
        }

        // Where focus came from, so close() can put it back. Without this a
        // keyboard user who closes the drawer is returned to the top of the
        // document and has to tab all the way down again.
        var lastFocused = null;

        function trapTab( e ) {
            if ( e.key !== 'Tab' ) return;
            var panel = mount.querySelector( '.mshield-drawer' );
            if ( ! panel ) return;
            // Queried on every press: the drawer's contents are rebuilt on
            // each open and the "Get IP" button removes itself, so a cached
            // list would go stale.
            var f = panel.querySelectorAll( 'a[href], button:not([disabled]), input:not([disabled]), select, textarea, [tabindex]:not([tabindex="-1"])' );
            if ( ! f.length ) return;
            var first = f[ 0 ], last = f[ f.length - 1 ];
            if ( e.shiftKey && document.activeElement === first ) { last.focus(); e.preventDefault(); }
            else if ( ! e.shiftKey && document.activeElement === last ) { first.focus(); e.preventDefault(); }
        }

        function onKeydown( e ) {
            if ( e.key === 'Escape' ) { close(); return; }
            trapTab( e );
        }

        function open( d, row ) {
            lastFocused = document.activeElement;
            current = d; currentRow = row || null;
            var det = d.details || {};
            var rawLines = [];
            if ( det.ua )      rawLines.push( 'user-agent: ' + det.ua );
            if ( det.email )   rawLines.push( 'billing-email: ' + det.email );
            if ( det.user_id ) rawLines.push( 'user-id: ' + det.user_id );
            if ( det.uri )     rawLines.push( 'request-uri: ' + det.uri );
            var raw = rawLines.length ? rawLines.join( '\n' ) : __( 'No additional request data captured.', 'mighty-shield' );

            var actions = '';
            if ( d.wlUrl )  actions += '<a class="mshield-btn" style="flex:1;justify-content:center" href="' + esc( d.wlUrl ) + '">' + esc( __( 'Allowlist IP', 'mighty-shield' ) ) + '</a>';
            if ( d.blockUrl ) actions += '<a class="mshield-btn is-danger" style="flex:1;justify-content:center" href="' + esc( d.blockUrl ) + '">' + esc( __( 'Block permanently', 'mighty-shield' ) ) + '</a>';

            mount.innerHTML =
                '<div class="mshield-drawer-overlay" data-close>' +
                  '<div class="mshield-drawer" role="dialog" aria-modal="true" tabindex="-1" aria-labelledby="mshield-drawer-title">' +
                    '<div class="mshield-drawer-head">' +
                      '<div><div class="mshield-card-title" id="mshield-drawer-title">' + esc( __( 'Event detail', 'mighty-shield' ) ) + '</div>' +
                      '<div class="mshield-mono" style="font-size:12px;color:var(--fg-3);margin-top:2px">' + esc( d.time || '' ) + '</div></div>' +
                      '<span class="mshield-spacer"></span>' +
                      '<button class="mshield-btn is-small" data-close aria-label="' + esc( __( 'Close', 'mighty-shield' ) ) + '">&times;</button>' +
                    '</div>' +
                    '<div class="mshield-drawer-body">' +
                      '<div><span class="mshield-pill ' + ( pillClass[ d.action ] || '' ) + '"><span class="dot"></span>' + esc( d.actionLabel || d.action || '' ) + '</span></div>' +
                      '<div class="mshield-kv">' +
                        '<span class="k">' + esc( __( 'IP address', 'mighty-shield' ) ) + '</span><span class="mshield-mono">' + esc( d.ip || '' ) + '</span>' +
                        '<span class="k">' + esc( __( 'Endpoint', 'mighty-shield' ) ) + '</span><span class="mshield-mono" style="font-size:12.5px">' + esc( d.endpoint || '' ) + '</span>' +
                        '<span class="k">' + esc( __( 'Reason', 'mighty-shield' ) ) + '</span><span>' + esc( d.reason || '' ) + '</span>' +
                        ( det.user_label ? '<span class="k">' + esc( __( 'User', 'mighty-shield' ) ) + '</span><span>' + esc( det.user_label ) + '</span>' : '' ) +
                      '</div>' +
                      ipIntelHtml( d ) +
                      '<div><div class="mshield-eyebrow">' + esc( __( 'Request data', 'mighty-shield' ) ) + '</div>' +
                      '<pre class="mshield-raw">' + esc( raw ) + '</pre></div>' +
                    '</div>' +
                    ( actions ? '<div class="mshield-drawer-foot">' + actions + '</div>' : '' ) +
                  '</div>' +
                '</div>';

            var panel = mount.querySelector( '.mshield-drawer' );
            if ( panel ) panel.focus();

            document.addEventListener( 'keydown', onKeydown );
        }

        function close() {
            if ( ! mount.firstChild ) return;
            document.removeEventListener( 'keydown', onKeydown );
            mount.innerHTML = '';
            // Back to the control that opened it.
            if ( lastFocused && document.contains( lastFocused ) ) lastFocused.focus();
            lastFocused = null;
        }

        document.querySelectorAll( '.mshield-logrow.is-clickable' ).forEach( function( row ) {
            row.addEventListener( 'click', function( e ) {
                // Let checkboxes and inner links behave normally.
                if ( e.target.closest( 'input, a' ) ) return;
                open( rowData( row ), row );
            } );

            // The row is a div, and a div does not take focus -- so until now
            // the whole detail drawer was reachable by pointer only, even
            // though the stylesheet has carried a :focus-visible ring for this
            // row all along. The row keeps its click as a pointer
            // convenience; this button is the real control.
            //
            // A button, not role="button" on the row itself: the row contains
            // the bulk-select checkbox, and a button's presentational-children
            // requirement would flatten that checkbox out of the accessibility
            // tree entirely.
            var btn = row.querySelector( '[data-ms-details]' );
            if ( btn ) {
                btn.addEventListener( 'click', function( e ) {
                    e.preventDefault();
                    e.stopPropagation();
                    open( rowData( row ), row );
                } );
            }
        } );

        mount.addEventListener( 'click', function( e ) {
            if ( e.target.hasAttribute( 'data-close' ) || e.target.closest( '[data-close]' ) === e.target ) {
                if ( e.target.classList.contains( 'mshield-drawer-overlay' ) || e.target.hasAttribute( 'data-close' ) ) close();
            }
        } );

        // "Get IP" button inside the drawer — fetch + cache without a reload.
        mount.addEventListener( 'click', function( e ) {
            var btn = e.target.closest( '[data-getip]' );
            if ( ! btn || ! current || ! cfg.ajaxUrl ) return;
            e.preventDefault();
            btn.disabled = true;
            btn.textContent = __( 'Looking up…', 'mighty-shield' );

            var body = new URLSearchParams();
            body.set( 'action', 'mshield_get_ip' );
            body.set( 'nonce', cfg.ipNonce || '' );
            body.set( 'ip', current.ip || '' );

            fetch( cfg.ajaxUrl, { method:'POST', credentials:'same-origin', headers:{ 'Content-Type':'application/x-www-form-urlencoded' }, body: body.toString() } )
                .then( function( r ) { return r.json(); } )
                .then( function( res ) {
                    if ( res && res.success && res.data ) {
                        current.ipData = { status: res.data.status || 'success', city:res.data.city, region:res.data.region, country:res.data.country, org:res.data.org };
                        if ( currentRow ) { try { currentRow.setAttribute( 'data-event', JSON.stringify( current ) ); } catch ( err ) {} }
                        var el = document.getElementById( 'mshield-ipintel' );
                        if ( el ) el.outerHTML = ipIntelHtml( current );
                    } else {
                        btn.disabled = false;
                        btn.textContent = __( 'Get IP', 'mighty-shield' );
                        var msg = document.createElement( 'div' );
                        msg.style.cssText = 'color:var(--ink-danger);font-size:12.5px;margin-top:6px';
                        msg.textContent = ( res && res.data && res.data.message ) || __( 'Lookup failed. Please try again.', 'mighty-shield' );
                        btn.parentNode.appendChild( msg );
                    }
                } )
                .catch( function() { btn.disabled = false; btn.textContent = __( 'Get IP', 'mighty-shield' ); } );
        } );

    }

    /* ---------- Show a row only when a control says so ---------- */
    /*
     * One helper, replacing three near-identical <script> blocks that had been
     * copied between ai.php, blocking.php and whitelist.php -- each watching a
     * radio or a select and showing or hiding the rows that belong to it.
     *
     * Markup contract, on the element that should appear and disappear:
     *
     *     data-ms-show-when="<control name>:<value>[,<value>]"
     *     data-ms-show-when="<control name>:!<value>"      (negated)
     *
     * It toggles the `hidden` ATTRIBUTE rather than style.display, because
     * `.mshield-app [hidden] { display:none !important }` already exists in
     * the stylesheet for exactly this -- the note beside it records the bug
     * where an author display rule beat an inline one. Reusing that hook
     * honours a decision already made instead of inventing a second mechanism.
     *
     * The initial state is applied here and not server-side on purpose: a row
     * hidden in the delivered HTML would stay hidden for anyone without JS,
     * which is a regression, not a fix.
     */
    function initReveal() {

        var els = document.querySelectorAll( '[data-ms-show-when]' );
        if ( ! els.length ) return;

        var watched = {};

        function controlValue( name ) {
            var checked = document.querySelector( 'input[name="' + name + '"]:checked' );
            if ( checked ) return checked.value;
            var field = document.querySelector( '[name="' + name + '"]' );
            return field ? field.value : '';
        }

        function sync() {
            els.forEach( function ( el ) {
                var spec = el.getAttribute( 'data-ms-show-when' ) || '';
                var at   = spec.indexOf( ':' );
                if ( at < 0 ) return;

                var name = spec.slice( 0, at );
                var want = spec.slice( at + 1 );
                var neg  = want.charAt( 0 ) === '!';
                if ( neg ) want = want.slice( 1 );

                var now   = controlValue( name );
                var match = want.split( ',' ).indexOf( now ) !== -1;

                el.hidden = neg ? match : ! match;
            } );
        }

        els.forEach( function ( el ) {
            var spec = el.getAttribute( 'data-ms-show-when' ) || '';
            var name = spec.split( ':' )[ 0 ];
            if ( ! name || watched[ name ] ) return;
            watched[ name ] = true;
            document.querySelectorAll( '[name="' + name + '"]' ).forEach( function ( input ) {
                input.addEventListener( 'change', sync );
            } );
        } );

        sync();

    }

    /* ---------- Documentation: which section am I in ---------- */
    /*
     * Was a <script> at the foot of the manual's own view. It is the same app,
     * so it lives with the rest of the behaviour.
     *
     * The sorting below is load-bearing and is kept exactly as it was: the
     * sections are ordered by their position on the page, not by their order
     * in the sidebar. The two were once assumed to be the same, and when they
     * drifted the highlight stuck on whichever link came last in the sidebar
     * rather than the section being read.
     *
     * aria-current is new. The highlight was a colour and a left border, which
     * is nothing at all to a screen reader.
     */
    function initDocsNav() {

        var nav = document.querySelector( '.mshield-docs-nav' );
        if ( ! nav ) return;

        var links = Array.prototype.slice.call( nav.querySelectorAll( 'a' ) );

        var sections = links
            .map( function ( a ) { return document.getElementById( a.getAttribute( 'href' ).slice( 1 ) ); } )
            .filter( Boolean )
            .sort( function ( a, b ) { return a.offsetTop - b.offsetTop; } );

        if ( ! sections.length ) return;

        var last = null;

        function onScroll() {
            var pos = window.scrollY + 120;
            var current = sections[ 0 ];
            for ( var i = 0; i < sections.length; i++ ) {
                if ( sections[ i ].offsetTop <= pos ) current = sections[ i ];
            }
            if ( current === last ) return;
            last = current;
            links.forEach( function ( a ) {
                var on = current && a.getAttribute( 'href' ) === '#' + current.id;
                a.classList.toggle( 'active', on );
                if ( on ) { a.setAttribute( 'aria-current', 'true' ); }
                else { a.removeAttribute( 'aria-current' ); }
            } );
        }

        window.addEventListener( 'scroll', onScroll, { passive: true } );
        onScroll();

    }

    /* ---------- Logs bulk select ---------- */
    function initBulk() {
        var all = document.getElementById( 'mshield-check-all' );
        if ( ! all ) return;
        var boxes = document.querySelectorAll( '.mshield-logcheck' );
        var count = document.getElementById( 'mshield-sel-count' );

        function refresh() {
            var n = 0;
            boxes.forEach( function( b ) { if ( b.checked ) n++; } );
            /* translators: %d: number of log rows ticked. */
            if ( count ) count.textContent = sprintf( _n( '%d selected', '%d selected', n, 'mighty-shield' ), n );
        }
        all.addEventListener( 'change', function() {
            boxes.forEach( function( b ) { b.checked = all.checked; } );
            refresh();
        } );
        boxes.forEach( function( b ) { b.addEventListener( 'change', refresh ); } );
        refresh();
    }

    /* ---------- Radio-bubble groups ---------- */
    function initRadios() {
        document.querySelectorAll( '.mshield-radios input[type="radio"]' ).forEach( function( input ) {
            input.addEventListener( 'change', function() {
                var group = input.closest( '.mshield-radios' );
                if ( ! group ) return;
                group.querySelectorAll( '.mshield-radio' ).forEach( function( lbl ) {
                    var r = lbl.querySelector( 'input[type="radio"]' );
                    lbl.classList.toggle( 'is-checked', !!( r && r.checked ) );
                } );
            } );
        } );
    }

    /* ---------- Interactive events chart ---------- */
    function initChart() {
        var box = document.getElementById( 'mshield-chart' );
        var dataEl = document.getElementById( 'mshield-chart-data' );
        if ( ! box || ! dataEl ) return;

        var titles = {
            '30d': __( 'Events over the past 30 days', 'mighty-shield' ),
            '7d':  __( 'Events over the past 7 days', 'mighty-shield' ),
            '24h': __( 'Events over the past 24 hours', 'mighty-shield' ),
        };
        var titleEl = document.getElementById( 'mshield-chart-title' );
        var subEl   = document.getElementById( 'mshield-chart-sub' );
        var rangeEl = document.getElementById( 'mshield-chart-range' );

        var series = {};
        try { series = JSON.parse( dataEl.textContent || '{}' ); } catch ( e ) { series = {}; }

        // Geometry.
        var W = 760, H = 220, L = 40, Rr = 14, T = 12, Bt = H - 28;
        var pw = W - L - Rr, ph = Bt - T;

        function esc2( s ) { return String( s == null ? '' : s ).replace( /[&<>"]/g, function( c ) { return { '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;' }[c]; } ); }

        // The chart's accessible name. The dashboard has a visible <h2> to
        // point at; the WordPress dashboard widget has no title element at
        // all, so it falls back to a label. initChart() already treats the
        // title and the range as optional, and this follows that.
        function nameAttr() {
            return titleEl && titleEl.id
                ? ' aria-labelledby="' + titleEl.id + '"'
                : ' aria-label="' + esc2( __( 'Events over time', 'mighty-shield' ) ) + '"';
        }

        function srTable( s ) {
            var labels = s.labels || [], B = s.blocked || [], R = s.rate_limited || [], F = s.flagged || [];
            var head = '<caption>' + esc2( titleEl ? titleEl.textContent : __( 'Events over time', 'mighty-shield' ) ) + '</caption>' +
                '<thead><tr><th>' + esc2( __( 'Date', 'mighty-shield' ) ) + '</th><th>' + esc2( __( 'Blocked', 'mighty-shield' ) ) +
                '</th><th>' + esc2( __( 'Rate-limited', 'mighty-shield' ) ) + '</th><th>' + esc2( __( 'Flagged', 'mighty-shield' ) ) + '</th></tr></thead><tbody>';
            var body = '';
            for ( var i = 0; i < labels.length; i++ ) {
                body += '<tr><th scope="row">' + esc2( labels[ i ] ) + '</th><td>' + ( B[ i ] || 0 ) +
                    '</td><td>' + ( R[ i ] || 0 ) + '</td><td>' + ( F[ i ] || 0 ) + '</td></tr>';
            }
            return '<table class="screen-reader-text">' + head + body + '</tbody></table>';
        }

        // Spoken when the keyboard moves along the series.
        function announce( s, i ) {
            var live = document.getElementById( 'mshield-chart-live' );
            if ( ! live ) return;
            live.textContent = ( s.labels[ i ] || '' ) + ': ' +
                sprintf( __( '%1$d blocked, %2$d rate-limited, %3$d flagged', 'mighty-shield' ),
                    s.blocked[ i ] || 0, s.rate_limited[ i ] || 0, s.flagged[ i ] || 0 );
        }

        function render( s ) {
            var labels = s.labels || [], B = s.blocked || [], R = s.rate_limited || [], F = s.flagged || [];
            var n = labels.length;
            var max = 1;
            [ B, R, F ].forEach( function( a ) { a.forEach( function( v ) { if ( v > max ) max = v; } ); } );

            function X( i ) { return n > 1 ? L + i * ( pw / ( n - 1 ) ) : L + pw / 2; }
            function Y( v ) { return Bt - ( v / max ) * ph; }
            // A class, not a colour. The three series used to carry literal
            // hex, which is why the chart was the one thing on the page that
            // ignored the theme toggle -- and why the rate-limited line was
            // drawn in --warn at 2.22:1, near-invisible on a white card.
            // The stroke now comes from --chart-* in the stylesheet.
            function poly( a, cls, w ) {
                var pts = a.map( function( v, i ) { return X( i ).toFixed( 1 ) + ',' + Y( v ).toFixed( 1 ); } ).join( ' ' );
                return '<polyline points="' + pts + '" class="' + cls + '" fill="none" stroke-width="' + w + '" stroke-linejoin="round" stroke-linecap="round"></polyline>';
            }

            var grid = '';
            for ( var g = 0; g <= 2; g++ ) {
                var yy = T + ( ph * g / 2 );
                var val = Math.round( max * ( 1 - g / 2 ) );
                grid += '<line x1="' + L + '" y1="' + yy.toFixed( 1 ) + '" x2="' + ( W - Rr ) + '" y2="' + yy.toFixed( 1 ) + '" stroke="var(--line-2)"></line>';
                grid += '<text x="' + ( L - 6 ) + '" y="' + ( yy + 3 ).toFixed( 1 ) + '" text-anchor="end" font-size="10.5" class="ms-axis-y" fill="var(--fg-3)">' + val + '</text>';
            }

            var step = Math.max( 1, Math.ceil( n / 8 ) ), xl = '';
            for ( var i = 0; i < n; i += step ) {
                xl += '<text x="' + X( i ).toFixed( 1 ) + '" y="' + ( H - 8 ) + '" text-anchor="middle" font-size="10.5" class="ms-axis-x" fill="var(--fg-3)">' + esc2( labels[ i ] ) + '</text>';
            }

            box.innerHTML =
                '<svg viewBox="0 0 ' + W + ' ' + H + '" class="mshield-chart" id="mshield-chart-svg"' +
                    ' role="img" tabindex="0"' + nameAttr() + '>' +
                    grid + xl +
                    poly( F, 'ms-s-flagged', 2.2 ) + poly( R, 'ms-s-rate', 2.2 ) + poly( B, 'ms-s-blocked', 2.4 ) +
                    '<line id="mshield-guide" x1="0" y1="' + T + '" x2="0" y2="' + Bt + '" stroke="var(--fg-3)" stroke-width="1" opacity="0"></line>' +
                    '<g id="mshield-dots"></g>' +
                    '<rect id="mshield-hit" x="' + L + '" y="' + T + '" width="' + pw + '" height="' + ph + '" fill="transparent" style="cursor:crosshair"></rect>' +
                '</svg>' +
                '<div class="mshield-charttip" id="mshield-charttip" style="opacity:0"></div>' +
                // The real fallback. An aria-label cannot carry thirty data
                // points, and a chart nobody can read is a chart that is only
                // decorative. Hidden visually, present to a screen reader.
                srTable( s ) +
                '<div class="screen-reader-text" role="status" aria-live="polite" id="mshield-chart-live"></div>';

            // Sub line: totals for the visible range.
            if ( subEl ) {
                var tot = 0, blk = 0;
                B.forEach( function( v ) { tot += v; blk += v; } );
                R.forEach( function( v ) { tot += v; } );
                F.forEach( function( v ) { tot += v; } );
                var pct = tot > 0 ? Math.round( blk / tot * 100 ) : 0;
                /* translators: 1: number of events, 2: percentage of them that were blocked. */
                subEl.textContent = sprintf( __( '%1$s events · %2$d%% blocked', 'mighty-shield' ), tot.toLocaleString(), pct );
            }

            attachHover( s, X, Y, n );
        }

        function attachHover( s, X, Y, n ) {
            var svg   = document.getElementById( 'mshield-chart-svg' );
            var hit   = document.getElementById( 'mshield-hit' );
            var guide = document.getElementById( 'mshield-guide' );
            var dots  = document.getElementById( 'mshield-dots' );
            var tip   = document.getElementById( 'mshield-charttip' );
            if ( ! svg || ! hit ) return;

            function hide() { guide.setAttribute( 'opacity', '0' ); dots.innerHTML = ''; tip.style.opacity = '0'; }

            // One code path, three ways in: the pointer, the arrow keys and
            // blur. The body of this used to live inside the mousemove
            // handler, which is why the chart was pointer-only.
            var cur = 0;

            function showPoint( i ) {
                i = Math.max( 0, Math.min( n - 1, i ) );
                cur = i;

                var rect = svg.getBoundingClientRect();
                var px = X( i );
                guide.setAttribute( 'x1', px ); guide.setAttribute( 'x2', px ); guide.setAttribute( 'opacity', '1' );

                var cols = [ [ s.blocked, 'ms-s-blocked' ], [ s.rate_limited, 'ms-s-rate' ], [ s.flagged, 'ms-s-flagged' ] ];
                var dm = '';
                cols.forEach( function( c ) { dm += '<circle cx="' + px.toFixed( 1 ) + '" cy="' + Y( c[0][i] ).toFixed( 1 ) + '" r="3.6" fill="var(--surface)" class="' + c[1] + '" stroke-width="2.2"></circle>'; } );
                dots.innerHTML = dm;

                tip.innerHTML =
                    '<div class="t-label">' + esc2( s.labels[ i ] ) + '</div>' +
                    '<div class="t-row"><i class="is-blocked"></i>' + esc2( __( 'Blocked', 'mighty-shield' ) ) + ' <b>' + s.blocked[ i ] + '</b></div>' +
                    '<div class="t-row"><i class="is-rate"></i>' + esc2( __( 'Rate-limited', 'mighty-shield' ) ) + ' <b>' + s.rate_limited[ i ] + '</b></div>' +
                    '<div class="t-row"><i class="is-flag"></i>' + esc2( __( 'Flagged', 'mighty-shield' ) ) + ' <b>' + s.flagged[ i ] + '</b></div>';
                var leftPx = ( px / W ) * rect.width;
                tip.style.left = Math.min( rect.width - 150, Math.max( 0, leftPx + 10 ) ) + 'px';
                tip.style.opacity = '1';
                announce( s, i );
            }

            hit.addEventListener( 'mousemove', function( e ) {
                var rect = svg.getBoundingClientRect();
                var vbx  = ( e.clientX - rect.left ) / rect.width * W;
                showPoint( n > 1 ? Math.round( ( vbx - L ) / ( pw / ( n - 1 ) ) ) : 0 );
            } );
            hit.addEventListener( 'mouseleave', hide );

            // Clamped, never wrapped -- the stepper makes the same choice a
            // few hundred lines down, and for the same reason: running off
            // the end of a range should stop, not teleport.
            svg.addEventListener( 'keydown', function( e ) {
                var k = e.key;
                if ( k === 'ArrowRight' ) { showPoint( cur + 1 ); }
                else if ( k === 'ArrowLeft' ) { showPoint( cur - 1 ); }
                else if ( k === 'Home' ) { showPoint( 0 ); }
                else if ( k === 'End' ) { showPoint( n - 1 ); }
                else { return; }
                e.preventDefault();
            } );
            svg.addEventListener( 'blur', hide );
        }

        function setRange( range, btn ) {
            if ( rangeEl ) {
                rangeEl.querySelectorAll( '.mshield-range-btn' ).forEach( function( b ) { b.classList.toggle( 'is-active', b === btn ); } );
            }
            if ( titleEl && titles[ range ] ) titleEl.textContent = titles[ range ];

            if ( ! cfg.ajaxUrl ) return;
            var url = cfg.ajaxUrl + '?action=mshield_chart&range=' + encodeURIComponent( range ) + '&nonce=' + encodeURIComponent( cfg.chartNonce || '' );
            fetch( url, { credentials:'same-origin' } )
                .then( function( r ) { return r.json(); } )
                .then( function( res ) { if ( res && res.success ) render( res.data ); } )
                .catch( function() {} );
        }

        if ( rangeEl ) {
            rangeEl.addEventListener( 'click', function( e ) {
                var btn = e.target.closest( '.mshield-range-btn' );
                if ( ! btn ) return;
                setRange( btn.getAttribute( 'data-range' ), btn );
            } );
        }

        render( series );
    }


    /**
     * Force-level / action steppers.
     *
     * A coloured bubble between two arrows, standing in for a select. The
     * hidden input is what posts, so the stored value survives on a page where
     * this never runs -- it just cannot be changed there.
     *
     * Shared by Scoring's Force level and Blocking's Action so the two cannot
     * drift; the choices come from a data attribute, so the order is whatever
     * the server said it was.
     */
    // What every action does, written into the page by the Shielding tab. The
    // stepper changes a name; without this the sentence under it, the money
    // and the "Reaches processor" pill went on describing the SAVED action,
    // so stepping to another one left the merchant reading a contradiction.
    var actionDetail = null;

    function actionDetails() {
        if ( actionDetail !== null ) return actionDetail;
        actionDetail = {};
        var el = document.getElementById( 'mshield-action-detail' );
        if ( el ) { try { actionDetail = JSON.parse( el.textContent ) || {}; } catch ( e ) {} }
        return actionDetail;
    }

    // Text and one class only: nothing from the island is ever parsed as HTML.
    function updateDetail( box, key ) {

        var row = box.closest ? box.closest( 'tr' ) : null;
        if ( ! row ) return;

        var d = actionDetails()[ key ];
        if ( ! d ) return;

        function put( sel, text ) {
            var el = row.querySelector( sel );
            if ( ! el ) return;
            el.textContent = text || '';
            el.hidden = ! text;
        }

        // The description always has something to say, so it is never hidden.
        var desc = row.querySelector( '[data-detail-desc]' );
        if ( desc ) desc.textContent = d.desc || '';

        put( '[data-detail-money]', d.money );
        put( '[data-detail-fallback]', d.fallback );

        var pill = row.querySelector( '[data-detail-gateway] .mshield-pill' );
        if ( pill ) {
            pill.className = 'mshield-pill ' + ( d.gateway ? 'is-ok' : 'is-danger' );
            pill.innerHTML = '';
            var dot = document.createElement( 'span' );
            dot.className = 'dot';
            pill.appendChild( dot );
            pill.appendChild( document.createTextNode( d.gateway ? d.allowed : d.blocked ) );
        }

    }

    function initSteppers() {

        document.querySelectorAll( '.mshield-stepper' ).forEach( function( box ) {

            var choices, keys;
            try { choices = JSON.parse( box.getAttribute( 'data-choices' ) ); }
            catch ( e ) { return; }

            keys = Object.keys( choices );
            if ( ! keys.length ) return;

            var input = box.querySelector( 'input[type="hidden"]' ),
                value = box.querySelector( '.ms-value' ),
                down  = box.querySelector( '.is-down' ),
                up    = box.querySelector( '.is-up' );

            if ( ! input || ! value || ! down || ! up ) return;

            function render( i ) {
                var key = keys[ i ];
                input.value = key;
                value.textContent = choices[ key ];
                // The level class carries the colour, so the bubble matches the
                // trust ramp on the same page. Blocking's steppers are marked
                // is-plain and keep one colour throughout.
                value.className = 'ms-value s-' + key;
                down.disabled = ( i === 0 );
                up.disabled   = ( i === keys.length - 1 );
                // Steppers that describe what they choose say so as they step.
                if ( box.hasAttribute( 'data-details' ) ) updateDetail( box, key );
            }

            function step( by ) {
                var i = keys.indexOf( input.value );
                if ( i < 0 ) i = 0;
                // Clamp, never wrap: wrapping would put the most severe choice
                // one keypress from the least.
                render( Math.max( 0, Math.min( keys.length - 1, i + by ) ) );
            }

            down.addEventListener( 'click', function() { step( -1 ); } );
            up.addEventListener( 'click', function() { step( 1 ); } );

        } );

    }

    /* ---------- Order panel ---------- */
    // The "Use AI to Review" checkbox rides on the Rate Order link rather than
    // in a form: WooCommerce wraps order metaboxes in its own <form id="order">
    // and browsers drop nested forms, so a form here would submit WooCommerce's
    // order update instead. Rewriting the href keeps one nonce and one handler.
    function initOrderPanel() {

        var rate = document.querySelector( '[data-mshield-rate]' );
        var ai   = document.getElementById( 'mshield-use-ai' );
        if ( ! rate || ! ai ) return;

        function sync() {
            var url;
            try { url = new URL( rate.href, window.location.origin ); }
            catch ( e ) { return; }
            if ( ai.checked ) { url.searchParams.set( 'use_ai', '1' ); }
            else { url.searchParams.delete( 'use_ai' ); }
            rate.href = url.toString();
        }

        ai.addEventListener( 'change', sync );
        sync();

    }

    /* ---------- Scoring: the check grid ---------- */
    // Every score is on the page already; this only narrows the grid, opens a
    // row's extra fields, lands on a row from the order screen's link, and
    // counts what changed so the save bar can say so.
    var checksDirty = 0;

    function initChecks() {

        var wrap = document.getElementById( 'mshield-checks' );
        if ( ! wrap ) return;

        var rows    = Array.prototype.slice.call( wrap.querySelectorAll( '.mshield-checkrow[data-key]' ) );
        var groups  = Array.prototype.slice.call( wrap.querySelectorAll( '.mshield-checkgroup' ) );
        var find    = wrap.querySelector( '[data-checks-find]' );
        var chips   = Array.prototype.slice.call( wrap.querySelectorAll( '[data-checks-filter]' ) );
        var form    = document.getElementById( 'mshield-checks-form' );
        var savebar = document.getElementById( 'mshield-savebar' );
        var note    = savebar ? savebar.querySelector( '[data-savebar-note]' ) : null;
        if ( ! rows.length ) return;

        wrap.classList.add( 'is-js' );

        // The caret opens the row's <details>; without script the summary does.
        function setOpen( row, open ) {
            var det   = row.querySelector( '[data-check-details]' );
            var caret = row.querySelector( '[data-check-more]' );
            if ( ! det ) return;
            det.open = open;
            if ( caret ) caret.setAttribute( 'aria-expanded', open ? 'true' : 'false' );
        }
        rows.forEach( function( row ) {
            var caret = row.querySelector( '[data-check-more]' );
            var det   = row.querySelector( '[data-check-details]' );
            if ( ! caret || ! det ) return;
            caret.addEventListener( 'click', function() { setOpen( row, ! det.open ); } );
        } );

        // A chip, and the search box, narrow the grid; an empty group hides.
        var filter = 'all', query = '';
        function applyFilter() {
            rows.forEach( function( r ) {
                var flags = ' ' + ( r.getAttribute( 'data-flags' ) || '' ) + ' ';
                var ok = ( filter === 'all' || flags.indexOf( ' ' + filter + ' ' ) !== -1 )
                      && ( ! query || ( r.getAttribute( 'data-label' ) || '' ).indexOf( query ) !== -1 );
                r.classList.toggle( 'is-hidden', ! ok );
            } );
            groups.forEach( function( g ) {
                g.classList.toggle( 'is-hidden', ! g.querySelector( '.mshield-checkrow[data-key]:not(.is-hidden)' ) );
            } );
        }
        function resetFilter() {
            filter = 'all';
            query  = '';
            if ( find ) find.value = '';
            chips.forEach( function( x ) { x.classList.toggle( 'is-on', x.getAttribute( 'data-checks-filter' ) === 'all' ); } );
            applyFilter();
        }
        chips.forEach( function( c ) {
            c.addEventListener( 'click', function() {
                filter = c.getAttribute( 'data-checks-filter' ) || 'all';
                chips.forEach( function( x ) { x.classList.toggle( 'is-on', x === c ); } );
                applyFilter();
            } );
        } );
        if ( find ) {
            find.addEventListener( 'input', function() { query = find.value.trim().toLowerCase(); applyFilter(); } );
            // Enter in the search box must not submit the settings form.
            find.addEventListener( 'keydown', function( e ) { if ( e.key === 'Enter' ) e.preventDefault(); } );
        }

        // Arriving from "Adjust setting" on an order, or from a "fires with"
        // link: centre the row, open its fields, and flash it once.
        function land( hash ) {
            if ( ! hash || hash.indexOf( '#mshield-sig-' ) !== 0 ) return;
            var row;
            // The hash comes from the address bar; anyone can type anything.
            try { row = wrap.querySelector( hash ); } catch ( e ) { return; }
            if ( ! row ) return;
            if ( row.classList.contains( 'is-hidden' ) ) resetFilter();
            setOpen( row, true );
            if ( row.scrollIntoView ) row.scrollIntoView( { block: 'center' } );
            row.classList.remove( 'is-flash' );
            void row.offsetWidth;
            row.classList.add( 'is-flash' );
            window.setTimeout( function() { row.classList.remove( 'is-flash' ); }, 2600 );
        }
        window.addEventListener( 'hashchange', function() { land( window.location.hash ); } );
        land( window.location.hash );

        // Dirty tracking: a changed row is marked and the save bar counts it.
        var changed = {};
        function syncDirty() {
            checksDirty = Object.keys( changed ).length;
            rows.forEach( function( r ) { r.classList.toggle( 'is-changed', !! changed[ r.getAttribute( 'data-key' ) ] ); } );
            if ( savebar ) savebar.classList.toggle( 'is-dirty', checksDirty > 0 );
            if ( note ) {
                note.textContent = checksDirty > 0
                    /* translators: %d: number of checks with unsaved changes. */
                    ? sprintf( _n( '%d check changed', '%d checks changed', checksDirty, 'mighty-shield' ), checksDirty )
                    : '';
            }
        }
        function onChange( e ) {
            var t = e.target;
            if ( ! t || ! t.closest ) return;
            if ( t.hasAttribute && t.hasAttribute( 'data-checks-find' ) ) return;
            var row = t.closest( '.mshield-checkrow[data-key]' );
            if ( ! row ) return;
            changed[ row.getAttribute( 'data-key' ) ] = true;
            if ( t.hasAttribute( 'data-check-cost' ) ) {
                // Say what the number does, in step with the number. An empty
                // or half-typed box ("-") reads as nothing set rather than
                // flickering through a wrong answer.
                var effect = row.querySelector( '[data-check-effect]' );
                if ( effect ) {
                    var n = parseFloat( t.value );
                    effect.textContent = isNaN( n )
                        ? __( 'no rating', 'mighty-shield' )
                        : ( n < 0 ? __( 'earns trust back', 'mighty-shield' )
                                  : ( n === 0 ? __( 'no rating', 'mighty-shield' )
                                              : __( 'loses trust', 'mighty-shield' ) ) );
                }
            }
            if ( t.hasAttribute( 'data-check-on' ) ) {
                row.classList.toggle( 'is-off', ! t.checked );
                var flags = ( row.getAttribute( 'data-flags' ) || '' ).split( ' ' ).filter( function( f ) { return f && f !== 'off'; } );
                if ( ! t.checked ) flags.push( 'off' );
                row.setAttribute( 'data-flags', flags.join( ' ' ) );
            }
            syncDirty();
        }
        // Steppers change a hidden input, which fires no event of its own.
        wrap.addEventListener( 'click', function( e ) {
            var step = e.target.closest ? e.target.closest( '.ms-step' ) : null;
            if ( step ) onChange( { target: step } );
        } );
        if ( form ) {
            form.addEventListener( 'input', onChange );
            form.addEventListener( 'change', onChange );
            form.addEventListener( 'submit', function() { changed = {}; checksDirty = 0; } );
            window.addEventListener( 'beforeunload', function( e ) {
                if ( checksDirty > 0 ) { e.preventDefault(); e.returnValue = ''; }
            } );
        }

    }

    // Switching scoring profiles overwrites every trust cost, including any the
    // merchant tuned by hand, and throws away anything typed but not saved.
    // The link knows how many rows it would replace, so ask first.
    function initScoringProfile() {

        document.querySelectorAll( '[data-mshield-profile]' ).forEach( function( link ) {

            link.addEventListener( 'click', function( e ) {

                if ( checksDirty > 0 ) {
                    if ( ! window.confirm( __( 'You have unsaved changes below. Switching the profile discards them. Continue?', 'mighty-shield' ) ) ) { e.preventDefault(); return; }
                    checksDirty = 0;
                }

                var changes = parseInt( link.getAttribute( 'data-mshield-changes' ), 10 );
                if ( ! changes || changes < 1 ) return;

                var name = link.getAttribute( 'data-mshield-profile' ) || '';
                /* translators: 1: the profile's name, 2: how many trust costs the merchant changed by hand. */
                var msg  = sprintf( _n(
                    'Switching to %1$s will replace %2$d trust cost you have changed, and switch every check back on. Continue?',
                    'Switching to %1$s will replace %2$d trust costs you have changed, and switch every check back on. Continue?',
                    changes,
                    'mighty-shield'
                ), name, changes );

                if ( ! window.confirm( msg ) ) e.preventDefault();

            } );

        } );

    }

    /* ---------- Test Connection ---------- */

    // One button, two services. The result is rendered beside it rather than as
    // a notice at the top of the page: the merchant clicked something specific
    // and the answer belongs where they are looking.
    function initTestConnection() {

        document.querySelectorAll( '.mshield-test' ).forEach( function( btn ) {

            var out   = btn.parentNode.querySelector( '.mshield-test-result' );
            var label = btn.textContent;

            // The test runs against the SAVED key. A key typed but not saved
            // would test the old one, so the button waits until it is saved.
            var testing = false;
            var form    = btn.closest( 'form' );
            var keys    = form ? Array.prototype.slice.call( form.querySelectorAll( 'input[type="password"]' ) ) : [];
            function syncDirty() {
                if ( testing ) return;
                var dirty = keys.some( function( k ) { return k.value !== ''; } );
                btn.disabled = dirty;
                btn.title    = dirty ? __( 'Save first', 'mighty-shield' ) : '';
            }
            keys.forEach( function( k ) { k.addEventListener( 'input', syncDirty ); } );
            syncDirty();

            btn.addEventListener( 'click', function() {

                if ( ! cfg.ajaxUrl ) return;

                testing         = true;
                btn.disabled    = true;
                btn.textContent = __( 'Testing…', 'mighty-shield' );
                if ( out ) { out.className = 'mshield-test-result'; out.textContent = ''; }

                var body = new URLSearchParams();
                body.set( 'action', 'mshield_test_connection' );
                body.set( 'nonce', cfg.testNonce || '' );
                body.set( 'service', btn.getAttribute( 'data-service' ) || '' );

                fetch( cfg.ajaxUrl, { method:'POST', credentials:'same-origin', headers:{ 'Content-Type':'application/x-www-form-urlencoded' }, body: body.toString() } )
                    .then( function( r ) { return r.json(); } )
                    .then( function( res ) {

                        var ok  = !! ( res && res.success && res.data && res.data.ok );
                        var msg = ( res && res.data && res.data.message )
                            || __( 'The test could not be run. Reload the page and try again.', 'mighty-shield' );

                        if ( out ) {
                            out.className   = 'mshield-test-result ' + ( ok ? 'is-ok' : 'is-bad' );
                            // textContent, always: this carries a third party's
                            // error message straight onto an admin screen.
                            out.textContent = msg;
                        }

                    } )
                    .catch( function() {
                        if ( out ) {
                            out.className   = 'mshield-test-result is-bad';
                            out.textContent = __( 'The test could not be run. Reload the page and try again.', 'mighty-shield' );
                        }
                    } )
                    .then( function() { testing = false; btn.textContent = label; syncDirty(); } );

            } );

        } );

    }

    /* ---------- Save bars ---------- */
    // Every settings tab ends with the same bar, so every settings tab gets
    // the same behaviour: it pins itself to the foot of the window and says
    // how much is unsaved. Scoring counts changed CHECKS, which says more
    // than a field count on a page of 56 rows, so it keeps its own counter.
    function initSaveBars() {

        document.querySelectorAll( '.mshield-savebar' ).forEach( function( bar ) {

            var form = bar.closest ? bar.closest( 'form' ) : null;
            if ( ! form || form.id === 'mshield-checks-form' ) return;

            var note = bar.querySelector( '[data-savebar-note]' );

            // Against the values the page was served with, not a snapshot:
            // defaultValue and defaultChecked are exactly that, so a field
            // typed back to what it was stops counting.
            function changed() {
                var n = 0;
                form.querySelectorAll( 'input, select, textarea' ).forEach( function( el ) {
                    if ( el.disabled || el.type === 'submit' || el.type === 'button' ) return;
                    if ( el.type === 'checkbox' || el.type === 'radio' ) {
                        if ( el.checked !== el.defaultChecked ) n++;
                    } else if ( el.tagName === 'SELECT' ) {
                        var def = Array.prototype.filter.call( el.options, function( o ) { return o.defaultSelected; } )[ 0 ];
                        if ( def ? el.value !== def.value : el.selectedIndex !== 0 ) n++;
                    } else if ( el.value !== el.defaultValue ) {
                        n++;
                    }
                } );
                return n;
            }

            function sync() {
                var n = changed();
                bar.classList.toggle( 'is-dirty', n > 0 );
                if ( note ) {
                    note.textContent = n > 0
                        /* translators: %d: number of settings changed but not yet saved. */
                        ? sprintf( _n( '%d change', '%d changes', n, 'mighty-shield' ), n )
                        : '';
                }
            }

            form.addEventListener( 'input', sync );
            form.addEventListener( 'change', sync );
            // A stepper writes to a hidden input, which fires nothing of its
            // own, so the click is the signal.
            form.addEventListener( 'click', function( e ) {
                if ( e.target.closest && e.target.closest( '.ms-step' ) ) sync();
            } );

            sync();

        } );

    }

    /* ---------- Log filters ---------- */
    // A changed select applies itself; the Filter button stays for the search
    // box and for a browser without script.
    function initLogFilters() {
        var form = document.querySelector( '.mshield-filters' );
        if ( ! form ) return;
        form.querySelectorAll( 'select' ).forEach( function( sel ) {
            sel.addEventListener( 'change', function() { form.submit(); } );
        } );
    }

    /* ---------- Past-orders rating ---------- */
    // While the run is on, the counter follows it; when it ends, the page
    // reloads to show the finished state.
    function initBackfill() {
        var card = document.getElementById( 'mshield-backfill' );
        if ( ! card || card.getAttribute( 'data-running' ) !== '1' || ! cfg.ajaxUrl ) return;

        var done  = card.querySelector( '[data-bf="done"]' );
        var total = card.querySelector( '[data-bf="total"]' );

        function poll() {
            var url = cfg.ajaxUrl + '?action=mshield_backfill_state&nonce=' + encodeURIComponent( cfg.bfNonce || '' );
            fetch( url, { credentials:'same-origin' } )
                .then( function( r ) { return r.json(); } )
                .then( function( res ) {
                    if ( ! res || ! res.success || ! res.data ) return;
                    if ( res.data.status !== 'running' ) { window.location.reload(); return; }
                    if ( done )  done.textContent  = res.data.done;
                    if ( total ) total.textContent = res.data.total;
                    setTimeout( poll, 5000 );
                } )
                .catch( function() { setTimeout( poll, 15000 ); } );
        }

        setTimeout( poll, 5000 );
    }

    ready( function() { initTheme(); initDrawer(); initBulk(); initRadios(); initSteppers(); initChart(); initOrderPanel(); initChecks(); initScoringProfile(); initTestConnection(); initSaveBars(); initLogFilters(); initBackfill(); initReveal(); initDocsNav(); } );

} )();
