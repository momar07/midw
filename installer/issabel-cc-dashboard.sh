#!/bin/bash
# Adds the supervisor dashboard to the sidebar of Issabel.
#
#   installer/issabel-cc-dashboard.sh
#
# It runs on the Issabel box. It creates the six modules of the dashboard, the
# menu entries and the permissions of the administrator.
#
# The menu of Issabel 4 lives in /var/www/db/menu.db:
#
#   menu (id, IdParent, Link, Name, Type, order_no)
#
# The framework joins the menu with the acl (paloSantoMenu.class.php):
#
#   FROM menu, (...) AS aclu WHERE acl_resource_name = id
#
# so the name of the acl resource must be the id of the menu entry, and the
# folder of a module must have the same name as the menu entry
# (index.php: "file_exists("modules/$selectedMenu/index.php")").

set -euo pipefail

MENU_DB=/var/www/db/menu.db
ACL_DB=/var/www/db/acl.db
MODULES_DIR=/var/www/html/modules
ENV_FILE=/opt/middleware/.env
DASHBOARD_URL=${DASHBOARD_URL:-http://192.168.2.22:8080}

if [ ! -f "$ENV_FILE" ]; then
    echo "FATAL: $ENV_FILE is not there" >&2
    exit 1
fi

ADMIN_TOKEN=$(grep '^ADMIN_TOKEN=' "$ENV_FILE" | cut -d= -f2- | tr -d '"' | tr -d "'" | tr -d '\r')
if [ -z "$ADMIN_TOKEN" ]; then
    echo "FATAL: there is no ADMIN_TOKEN in $ENV_FILE" >&2
    exit 1
fi

echo "== the token of the dashboard is read from $ENV_FILE"

#-----------------------------------------------------------------------------
# the modules
#-----------------------------------------------------------------------------
# The module reads the token from the .env of the middleware, so a new token
# is picked up without touching the module. The apache user needs to be in the
# asterisk group for that.
if ! id -nG apache | tr ' ' '\n' | grep -qx asterisk; then
    echo "== apache is added to the asterisk group (it needs to read the token)"
    usermod -a -G asterisk apache
fi

create_module() {
    local dir=$1
    local hash=$2
    local full=${3:-}
    # Optional 'full' chrome mode (pilot, 2026-12-02): the shell also
    # hides Issabel's own top bar, stretches the dashboard into the
    # freed space, and bridges a logout request from the dashboard
    # (which shows its own Logout button only in this mode) to the
    # real Issabel logout link it finds in the page. Off by default;
    # a module opts in with the third argument 'full'.
    local chrome=''
    local extra_js=''
    if [ "$full" = "full" ]; then
        chrome='&chrome=full'
        extra_js=" . '(function(){var logoutHref=\"\";function findLogout(){try{var as=document.querySelectorAll(\"a\");for(var i=0;i<as.length;i++){var h=as[i].getAttribute(\"href\")||\"\";if(h.indexOf(\"logout\")!==-1){logoutHref=h;return;}}}catch(e){}}function hideTop(){try{var f=document.getElementById(\"myframe\");if(!f)return;var sels=[\".main-header\",\"#header\",\"header\",\".navbar-static-top\",\"#topbar\",\".topbar\"];var bar=null;for(var i=0;i<sels.length&&!bar;i++){var els=document.querySelectorAll(sels[i]);for(var j=0;j<els.length;j++){var el=els[j];if(el.contains(f))continue;var r=el.getBoundingClientRect();if(r.top<=2&&r.height>=20&&r.height<=120){bar=el;break;}}}if(!bar){var as=document.querySelectorAll(\"a\");var la=null;for(var i=0;i<as.length;i++){var hh=as[i].getAttribute(\"href\")||\"\";if(hh.indexOf(\"logout\")!==-1){la=as[i];break;}}if(la){var el2=la;while(el2&&el2!==document.body){el2=el2.parentElement;if(!el2)break;if(el2.contains(f))break;var r2=el2.getBoundingClientRect();if(r2.height>120)break;if(r2.height>=20&&r2.top<=100&&r2.width>=300){bar=el2;}}}}if(bar)bar.style.display=\"none\";var cw=document.querySelector(\".content-wrapper\");if(cw){cw.style.paddingTop=\"0px\";cw.style.marginTop=\"0px\";}var ms=document.querySelector(\".main-sidebar\");if(ms){ms.style.paddingTop=\"0px\";}}catch(e){}}function flushFit(){try{var f=document.getElementById(\"myframe\");if(!f)return;f.style.display=\"block\";f.style.margin=\"0px\";var sbR=0;var all=document.querySelectorAll(\"body *\");for(var k=0;k<all.length;k++){var e=all[k];if(e.contains(f))continue;var rr=e.getBoundingClientRect();if(rr.left<=1&&rr.width>=40&&rr.width<=420&&rr.height>=window.innerHeight*0.75&&rr.right>sbR){sbR=rr.right;}}var el=f;for(var i=0;i<10;i++){el=el.parentElement;if(!el||el===document.body)break;var r=el.getBoundingClientRect();el.style.paddingRight=\"0px\";el.style.paddingTop=\"0px\";el.style.paddingBottom=\"0px\";el.style.marginTop=\"0px\";if(el.classList&&el.classList.contains(\"page-container\")){if(sbR>0){el.style.paddingLeft=sbR+\"px\";}}else if(r.left>0){el.style.paddingLeft=\"0px\";}else if(sbR>0){var pl=parseFloat(window.getComputedStyle(el).paddingLeft)||0;el.style.paddingLeft=(pl>=sbR?sbR:0)+\"px\";}if(sbR>0&&r.left>sbR&&!(el.classList&&el.classList.contains(\"content-wrapper\"))){el.style.marginLeft=\"0px\";el.style.marginRight=\"0px\";}if(el.classList&&el.classList.contains(\"content-wrapper\"))break;}}catch(e){}}function styleSidebar(){try{var f=document.getElementById(\"myframe\");if(!f)return;var sb=null,best=0;var all=document.querySelectorAll(\"body *\");for(var k=0;k<all.length;k++){var e=all[k];if(e.contains(f))continue;var r=e.getBoundingClientRect();if(r.left<=1&&r.width>=120&&r.width<=420&&r.height>=window.innerHeight*0.75&&r.width>best){best=r.width;sb=e;}}if(!sb)return;sb.classList.add(\"nelo-sidebar\");if(!document.getElementById(\"nelo-chrome-css\")){var st=document.createElement(\"style\");st.id=\"nelo-chrome-css\";st.textContent=\".nelo-sidebar{background:linear-gradient(180deg,#0b1e3a 0%,#103a52 100%) !important;color:#dbe9f5 !important;overflow-x:clip;}.nelo-sidebar *{background:transparent !important;border-color:rgba(255,255,255,0.09) !important;}.nelo-sidebar a{color:#c7d8e6 !important;}.nelo-sidebar a:hover{background:rgba(255,255,255,0.07) !important;color:#ffffff !important;}.nelo-sidebar .active>a,.nelo-sidebar a.active,.nelo-sidebar .selected>a,.nelo-sidebar li.active>a{background:transparent !important;color:#ffffff !important;font-weight:600 !important;}.nelo-sidebar form,.nelo-sidebar [class*=search]{max-width:100% !important;box-shadow:none !important;box-sizing:border-box !important;}.nelo-sidebar input{background:rgba(255,255,255,0.08) !important;border:1px solid rgba(255,255,255,0.15) !important;color:#ffffff !important;box-sizing:border-box !important;max-width:100% !important;box-shadow:none !important;}.nelo-sidebar input::placeholder{color:rgba(255,255,255,0.55) !important;}.nelo-brand{display:flex;align-items:center;gap:9px;padding:12px 14px 6px;}.nelo-brand-mark{width:32px;height:32px;border-radius:8px;background:#20c997;color:#04382a;font-weight:800;font-size:15px;display:inline-flex;align-items:center;justify-content:center;flex:none;}.nelo-brand-name{color:#ffffff;font-weight:800;font-size:16px;letter-spacing:1.2px;}.nelo-toggle-row{display:flex;justify-content:flex-end;padding:2px 10px 8px;}.nelo-toggle-btn{background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.15);color:#ffffff;border-radius:6px;width:30px;height:26px;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;padding:0;}.nelo-toggle-btn:hover{background:rgba(255,255,255,0.16);}.page-container.sidebar-collapsed .nelo-brand-name{display:none;}.page-container.sidebar-collapsed .nelo-brand{justify-content:center;padding-left:6px;padding-right:6px;}.page-container.sidebar-collapsed .nelo-toggle-row{justify-content:center;padding-left:2px;padding-right:2px;}\";document.head.appendChild(st);}if(!sb.querySelector(\".nelo-brand\")){var b=document.createElement(\"div\");b.className=\"nelo-brand\";b.innerHTML=\"<span class=\\\"nelo-brand-mark\\\">N</span><span class=\\\"nelo-brand-name\\\">NELO</span>\";sb.insertBefore(b,sb.firstChild);}if(!sb.querySelector(\".nelo-toggle-row\")){var tr=document.createElement(\"div\");tr.className=\"nelo-toggle-row\";var tb=document.createElement(\"button\");tb.type=\"button\";tb.className=\"nelo-toggle-btn\";tb.title=\"Toggle sidebar\";tb.innerHTML=\"<svg width=\\\"14\\\" height=\\\"14\\\" viewBox=\\\"0 0 24 24\\\" fill=\\\"none\\\" stroke=\\\"currentColor\\\" stroke-width=\\\"2.4\\\" stroke-linecap=\\\"round\\\"><path d=\\\"M4 7h16M4 12h16M4 17h16\\\"/></svg>\";tb.addEventListener(\"click\",function(){try{var ti=document.querySelector(\".sidebar-collapse-icon\");if(ti){ti.click();}else{var pc=document.querySelector(\".page-container\");if(pc){pc.classList.toggle(\"sidebar-collapsed\");}}}catch(e){try{var pc2=document.querySelector(\".page-container\");if(pc2){pc2.classList.toggle(\"sidebar-collapsed\");}}catch(_){}}setTimeout(all2,80);setTimeout(all2,400);setTimeout(all2,1000);setTimeout(all2,1800);});tr.appendChild(tb);var bb2=sb.querySelector(\".nelo-brand\");if(bb2&&bb2.nextSibling){sb.insertBefore(tr,bb2.nextSibling);}else{sb.insertBefore(tr,sb.firstChild);}}var bb=sb.querySelector(\".nelo-brand\");if(bb){try{if(!bb.dataset.basePb){bb.dataset.basePb=String(parseFloat(window.getComputedStyle(bb).paddingBottom)||0);}bb.style.paddingBottom=bb.dataset.basePb+\"px\";var nb=f.contentDocument?f.contentDocument.querySelector(\"nav\"):null;if(nb){var nh=nb.getBoundingClientRect().height;var bh=bb.getBoundingClientRect().height;if(nh>bh&&nh<140){bb.style.paddingBottom=(parseFloat(bb.dataset.basePb)+(nh-bh))+\"px\";}}}catch(e){}}var inp=sb.querySelector(\"input\");if(inp){inp.style.setProperty(\"width\",\"100%\",\"important\");inp.style.setProperty(\"max-width\",\"100%\",\"important\");inp.style.setProperty(\"box-sizing\",\"border-box\",\"important\");}var imgs=sb.querySelectorAll(\"img\");for(var i=0;i<imgs.length;i++){var s=(imgs[i].getAttribute(\"src\")||\"\")+\" \"+(imgs[i].getAttribute(\"alt\")||\"\");if(/issabel/i.test(s)){imgs[i].style.display=\"none\";}}if(/issabel/i.test(document.title)){document.title=document.title.replace(/issabel/ig,\"NELO\");}}catch(e){}}function all2(){findLogout();hideTop();styleSidebar();flushFit();try{var f=document.getElementById(\"myframe\");if(f){var r=f.getBoundingClientRect();var fh=0;var ft=document.querySelector(\"footer.main\");if(ft){fh=ft.offsetHeight+20;}var h=window.innerHeight-r.top-fh-2;if(h>320)f.style.height=h+\"px\";}}catch(e){}}window.addEventListener(\"message\",function(ev){try{if(ev.data&&ev.data.type===\"nelo-logout\"){findLogout();if(logoutHref){window.location.href=logoutHref;}}}catch(e){}});all2();window.addEventListener(\"load\",all2);window.addEventListener(\"resize\",all2);setTimeout(all2,400);setTimeout(all2,1500);})();'"
    fi
    echo "== the module $dir"
    install -d -o asterisk -g asterisk "$MODULES_DIR/$dir"
    cat > "$MODULES_DIR/$dir/index.php" <<EOF
<?php
/* vim: set expandtab tabstop=4 softtabstop=4 shiftwidth=4:
  Codificación: UTF-8
  +----------------------------------------------------------------------+
  | The supervisor dashboard of the call center, an iframe of the       |
  | middleware that serves it.                                          |
  +----------------------------------------------------------------------+
*/

/**
 * The dashboard is an iframe of the middleware. The shell mints a
 * short-lived single-use identity token for the Issabel user of this
 * session (HMAC with ISSABEL_SSO_SECRET from the .env of the
 * middleware) — the shared admin token never enters the browser.
 */
function _moduleContent(&\$smarty, \$module_name)
{
    \$env = '/opt/middleware/.env';
    \$secret = '';
    \$user = '';
    foreach (array('issabel_user', 'user', 'username', 'login_user') as \$k) {
        if (!empty(\$_SESSION[\$k]) && is_string(\$_SESSION[\$k])) { \$user = \$_SESSION[\$k]; break; }
    }
    if (file_exists(\$env) && is_readable(\$env)) {
        foreach (file(\$env) as \$line) {
            if (preg_match('/^ISSABEL_SSO_SECRET=(.*)$/', trim(\$line), \$m)) {
                \$secret = trim(\$m[1], " \"'\r\n");
                break;
            }
        }
    }
    if (\$secret === '' || \$user === '') {
        return '<div class="alert alert-danger">The dashboard identity is not configured: '
            . 'ISSABEL_SSO_SECRET is missing in /opt/middleware/.env, or there is no Issabel session user.</div>';
    }
    \$claims = array('issabel_user' => \$user, 'exp' => time() + 600, 'jti' => bin2hex(random_bytes(8)));
    \$payload = rtrim(strtr(base64_encode(json_encode(\$claims)), '+/', '-_'), '=');
    \$sso = \$payload . '.' . rtrim(strtr(base64_encode(hash_hmac('sha256', \$payload, \$secret, true)), '+/', '-_'), '=');
    # The dashboard is proxied by the web server of Issabel (/cc/), so the iframe
    # is on the same origin: a https page can not show a http iframe.
    \$https = (!empty(\$_SERVER['HTTPS']) && strtolower(\$_SERVER['HTTPS']) !== 'off');
    \$scheme = \$https ? 'https' : 'http';
    \$host = isset(\$_SERVER['HTTP_HOST']) ? \$_SERVER['HTTP_HOST'] : 'localhost';
    # The content of the module must be returned, not printed: the framework
    # puts it in the frame of the page, a print goes out before the frame.
    # The id myframe is the one of the theme: libs/js/iframe.js measures the
    # real place of the frame and gives it the height that is left.
    # The <script> after the iframe hides Issabel's breadcrumb / path
    # bar (the same trick as the WhatsApp shells) and stretches the
    # iframe to the bottom of the window, so the dashboard gets the
    # space the bar used to take.
    return '<iframe id="myframe" src="' . \$scheme . '://' . \$host . '/cc/?issabel_sso=' . urlencode(\$sso) . '${chrome}#${hash}"'
        . ' style="width:100%;height:calc(100vh - 110px);border:0" scrolling="no"></iframe>'
        . '<script>' . '(function(){function hideBar(){try{var f=document.getElementById("myframe");if(!f)return;var sels=[".content-header",".breadcrumb","#breadcrumb",".page-header",".module-title"];var bar=null;for(var i=0;i<sels.length&&!bar;i++){var els=document.querySelectorAll(sels[i]);for(var j=0;j<els.length;j++){var el=els[j];if(el.contains(f))continue;var r=el.getBoundingClientRect();if(r.height>0&&r.height<=90){bar=el;break;}}}if(!bar)return;var w=bar.parentElement;if(w&&!w.contains(f)&&w.children.length<=2){var wr=w.getBoundingClientRect();if(wr.height>0&&wr.height<=110){bar=w;}}bar.style.display="none";}catch(e){}}function fit(){try{var f=document.getElementById("myframe");if(!f)return;var r=f.getBoundingClientRect();if(r.top<0)return;var fh=0;var ft=document.querySelector("footer.main");if(ft){fh=ft.offsetHeight+20;}var h=window.innerHeight-r.top-fh-4;if(h>320)f.style.height=h+"px";}catch(e){}}function all(){hideBar();fit();}all();window.addEventListener("load",all);window.addEventListener("resize",fit);setTimeout(all,400);setTimeout(fit,1500);setTimeout(fit,3000);})();'${extra_js} . '</script>';
}
EOF
    chown asterisk:asterisk "$MODULES_DIR/$dir/index.php"
    chmod 644 "$MODULES_DIR/$dir/index.php"
}

create_module cc_monitor monitor full
create_module cc_agents_mgr agents full
create_module cc_pauses pauses full
create_module cc_reports reports full
create_module cc_crm crm full
create_module cc_report_builder report-builder full
create_module cc_recordings recordings full
create_module cc_tasks crm-my-tasks full
create_module cc_crm_settings crm-settings full
create_module cc_crm_scorecard crm-scorecard full
create_module cc_crm_automation crm-automation full
create_module cc_crm_selftest crm-selftest full
create_module cc_crm_quotations crm-quotations full
create_module cc_crm_products crm-products full
create_module cc_crm_campaigns crm-campaigns full

#-----------------------------------------------------------------------------
# adopt the owner's own CRM modules (created by hand in Issabel before
# the installer grew these views): same directories, same menu rows —
# only the shell is replaced with the minting one, so their identity
# comes from the Issabel session like every other page. The old shell
# is kept once as index.php.pre-sso.bak.
#-----------------------------------------------------------------------------
adopt_module() {
    local dir=$1
    local hash=$2
    local full=${3:-}
    if [ -d "$MODULES_DIR/$dir" ]; then
        if [ -f "$MODULES_DIR/$dir/index.php" ] && ! grep -q "issabel_sso" "$MODULES_DIR/$dir/index.php"; then
            cp -n "$MODULES_DIR/$dir/index.php" "$MODULES_DIR/$dir/index.php.pre-sso.bak" 2>/dev/null || true
        fi
        create_module "$dir" "$hash" "$full"
    fi
}
adopt_module crm_customers crm-customers full
adopt_module crm_tickets crm-tickets full
adopt_module crm_sales crm-sales full
adopt_module crm_reports crm-reports full

#-----------------------------------------------------------------------------
# the loader race of the theme
#-----------------------------------------------------------------------------
# The theme shows a loading overlay while the frame of a module loads and
# hides it on the load of the frame. But the show and the hide race each
# other (a fast frame — the dashboard is on the same box — is done before the
# handlers are in place), so the loader stayed on the screen until a refresh.
# The loader is off now: the url change shows nothing any more, the hides
# stay (they are no-ops without a loader).
for THEME_JS in /var/www/html/themes/*/js/iframe-show-loader.js; do
    [ -f "$THEME_JS" ] || continue
    if ! grep -q "the loader of the frame is disabled" "$THEME_JS"; then
        cp -a "$THEME_JS" "$THEME_JS.bak"
        cat > "$THEME_JS" <<'LOADER_PATCH'
// Detects if frame source changes to display loader
// and hides the loader on frame onload

// (cc patch) the loader of the frame is disabled: the frame of the dashboard
// is fast (the middleware is on the same box) and the show/hide race left the
// loader on the screen until a refresh. The show is off, the hide stays.
function iframeURLChange(iframe, callback) {
    var unloadHandler = function () {
        // Timeout needed because the URL changes immediately after
        // the `unload` event is dispatched.
        setTimeout(function () {
            callback(iframe.contentWindow.location.href);
        }, 0);
    };

    function attachUnload() {
        // Remove the unloadHandler in case it was already attached.
        // Otherwise, the change will be dispatched twice.
        iframe.contentWindow.removeEventListener("unload", unloadHandler);
        iframe.contentWindow.addEventListener("unload", unloadHandler);
    }

    iframe.addEventListener("load", attachUnload);
    attachUnload();
}

if($('#myframe').length>0) {

    // (cc patch) no loader: the url change shows nothing any more.
    iframeURLChange(document.getElementById("myframe"), function (newURL) {
    });

    $('#myframe').get(0).onload = function() {
      calcHeight();
      $('#neo-contentbox').LoadingOverlay('hide');
    };

    // (cc patch) a frame that finished loading before this script ran never
    // fires the event again: hide the loader here.
    var _ccLoaderTries = 0;
    var _ccLoaderPoll = function () {
        var f = document.getElementById('myframe');
        if (!f) { return; }
        var d = f.contentDocument || (f.contentWindow && f.contentWindow.document);
        if (d && d.readyState === 'complete') {
            calcHeight();
            $('#neo-contentbox').LoadingOverlay('hide');
            return;
        }
        if (++_ccLoaderTries < 50) { setTimeout(_ccLoaderPoll, 100); }
    };
    _ccLoaderPoll();
}
LOADER_PATCH
        echo "== the loader of $THEME_JS is disabled"
    fi
done

#-----------------------------------------------------------------------------
# NELO menu icons
#-----------------------------------------------------------------------------
# The menu rows this installer (and the WhatsApp package) adds carry no icon
# of their own: the tenant theme renders child rows as bare text and parent
# rows with a lone caret, so in the collapsed (mini) sidebar every NELO row
# looks broken - the text hides and nothing is left but the caret. The block
# below gives every NELO row a FontAwesome icon through the theme's own
# stylesheet (the theme already loads FontAwesome for its native rows),
# keyed by the menu id at the end of the link href. Marker-delimited and
# re-applied cleanly on every run; a pristine backup is kept once per file.
echo "== NELO menu icons"
NELO_ICON_CSS=$(cat <<'ICONCSS'
/* NELO-ICONS-BEGIN */
.sidebar-menu a[href*="menu=cc_"]::before,.sidebar-menu a[href*="menu=crm_"]::before,.sidebar-menu a[href*="menu=omnichannel"]::before{font-family:FontAwesome !important;font-style:normal;font-weight:normal;display:inline-block !important;float:none !important;order:-1 !important;width:20px;text-align:center;margin-right:6px;font-size:14px;line-height:1;-webkit-font-smoothing:antialiased;}
.sidebar-menu a[href$="menu=cc_parent"]::before{content:"\f025" !important;}
.sidebar-menu a[href$="menu=cc_monitor"]::before{content:"\f0e4" !important;}
.sidebar-menu a[href$="menu=cc_agents_mgr"]::before{content:"\f0c0" !important;}
.sidebar-menu a[href$="menu=cc_pauses"]::before{content:"\f04c" !important;}
.sidebar-menu a[href$="menu=cc_reports"]::before{content:"\f080" !important;}
.sidebar-menu a[href$="menu=cc_crm"]::before{content:"\f015" !important;}
.sidebar-menu a[href$="menu=cc_report_builder"]::before{content:"\f022" !important;}
.sidebar-menu a[href$="menu=cc_recordings"]::before{content:"\f130" !important;}
.sidebar-menu a[href$="menu=cc_tasks"]::before{content:"\f14a" !important;}
.sidebar-menu a[href$="menu=cc_crm_settings"]::before{content:"\f013" !important;}
.sidebar-menu a[href$="menu=cc_crm_scorecard"]::before{content:"\f091" !important;}
.sidebar-menu a[href$="menu=cc_crm_automation"]::before{content:"\f0d0" !important;}
.sidebar-menu a[href$="menu=cc_crm_selftest"]::before{content:"\f0c3" !important;}
.sidebar-menu a[href$="menu=cc_crm_quotations"]::before{content:"\f0f6" !important;}
.sidebar-menu a[href$="menu=cc_crm_products"]::before{content:"\f02d" !important;}
.sidebar-menu a[href$="menu=cc_crm_campaigns"]::before{content:"\f0a1" !important;}
.sidebar-menu a[href$="menu=crm_parent"]::before{content:"\f0b1" !important;}
.sidebar-menu a[href$="menu=crm_customers"]::before{content:"\f007" !important;}
.sidebar-menu a[href$="menu=crm_tickets"]::before{content:"\f145" !important;}
.sidebar-menu a[href$="menu=crm_sales"]::before{content:"\f201" !important;}
.sidebar-menu a[href$="menu=crm_reports"]::before{content:"\f1fe" !important;}
.sidebar-menu a[href$="menu=omnichannel"]::before{content:"\f232" !important;}
.sidebar-menu a[href$="menu=omnichannel_whatsapp"]::before{content:"\f086" !important;}
.sidebar-menu a[href$="menu=omnichannel_dashboard"]::before{content:"\f200" !important;}
.sidebar-menu a[href$="menu=omnichannel_settings"]::before{content:"\f085" !important;}
.sidebar-menu a[href$="menu=omnichannel_queue"]::before{content:"\f27a" !important;}
.sidebar-menu a[href$="menu=omnichannel_reports"]::before{content:"\f080" !important;}
.page-container.sidebar-collapsed .sidebar-menu a[href$="menu=cc_parent"] .fa-caret-right,.page-container.sidebar-collapsed .sidebar-menu a[href$="menu=crm_parent"] .fa-caret-right,.page-container.sidebar-collapsed .sidebar-menu a[href$="menu=omnichannel"] .fa-caret-right{display:none !important;}
.page-container.sidebar-collapsed .sidebar-menu a[href*="menu=cc_"]::before,.page-container.sidebar-collapsed .sidebar-menu a[href*="menu=crm_"]::before,.page-container.sidebar-collapsed .sidebar-menu a[href*="menu=omnichannel"]::before{display:block !important;float:none !important;width:auto !important;margin:0 auto !important;font-size:16px !important;}
.page-container.sidebar-collapsed .sidebar-menu a{padding-left:0 !important;padding-right:0 !important;text-align:center !important;}
.page-container.sidebar-collapsed .sidebar-menu a i{display:block !important;float:none !important;margin:0 auto !important;}
.page-container.sidebar-collapsed .sidebar-menu{overflow:visible !important;}
.page-container.sidebar-collapsed .sidebar-menu li ul{background:#0d2137 !important;border:1px solid rgba(140,190,230,.28) !important;border-radius:0 10px 10px 0 !important;box-shadow:0 12px 32px rgba(0,0,0,.5) !important;}
.page-container.sidebar-collapsed .sidebar-menu li ul a{color:#c7d8e6 !important;}
.page-container.sidebar-collapsed .sidebar-menu li ul a:hover{background:rgba(46,134,193,.28) !important;color:#ffffff !important;}
.page-container:not(.sidebar-collapsed) .sidebar-menu li li a[href*="menu=cc_"],.page-container:not(.sidebar-collapsed) .sidebar-menu li li a[href*="menu=crm_"],.page-container:not(.sidebar-collapsed) .sidebar-menu li li a[href*="menu=omnichannel"]{margin-left:22px !important;}
.sidebar-menu li.active,.sidebar-menu li.active > a,.sidebar-menu li.active > a:hover,.sidebar-menu a.active,.sidebar-menu li.open > a{background:transparent !important;}
/* NELO-ICONS-END */
ICONCSS
)
for THEME_CSS in /var/www/html/themes/tenant/css/purple.css /var/www/html/themes/tenant/css/neon-core.css /var/www/html/themes/farsi_rtl/css/purple.css /var/www/html/themes/farsi_rtl/css/neon-core.css; do
    [ -f "$THEME_CSS" ] || continue
    [ -f "$THEME_CSS.pre-nelo-icons.bak" ] || cp -a "$THEME_CSS" "$THEME_CSS.pre-nelo-icons.bak"
    if grep -q "NELO-ICONS-BEGIN" "$THEME_CSS"; then
        sed -i '/NELO-ICONS-BEGIN/,/NELO-ICONS-END/d' "$THEME_CSS"
    fi
    printf '%s\n' "$NELO_ICON_CSS" >> "$THEME_CSS"
    echo "== icons appended to $THEME_CSS"
done

#-----------------------------------------------------------------------------
# the browser tab title: NELO, not Issabel (login + app shell + popups)
#-----------------------------------------------------------------------------
echo "== NELO tab title"
for TITLE_TPL in /var/www/html/themes/tenant/_common/login.tpl /var/www/html/themes/tenant/_common/index.tpl /var/www/html/themes/tenant/_common/popup.tpl /var/www/html/themes/farsi_rtl/_common/login.tpl /var/www/html/themes/farsi_rtl/_common/index.tpl /var/www/html/themes/farsi_rtl/_common/popup.tpl; do
    [ -f "$TITLE_TPL" ] || continue
    sed -i 's|Issabel - {$PAGE_NAME}|NELO - {$PAGE_NAME}|g; s|<title>Issabel</title>|<title>NELO</title>|g' "$TITLE_TPL"
    echo "== title set in $TITLE_TPL"
done

#-----------------------------------------------------------------------------
# the menu
#-----------------------------------------------------------------------------
echo "== the menu"
sqlite3 "$MENU_DB" <<SQL
BEGIN;
DELETE FROM menu WHERE id IN ('cc_parent', 'cc_monitor', 'cc_agents_mgr', 'cc_pauses', 'cc_reports', 'cc_crm', 'cc_report_builder', 'cc_recordings', 'cc_tasks', 'cc_crm_settings', 'cc_crm_scorecard', 'cc_crm_automation', 'cc_crm_selftest', 'cc_crm_quotations', 'cc_crm_products', 'cc_crm_campaigns');
-- The order matters: Issabel removes a menu entry whose parent is not in the
-- list yet and only adds it back when a child points to it, so the category
-- has to come before its modules (like every other category of Issabel).
INSERT INTO menu (id, IdParent, Link, Name, Type, order_no) VALUES
    ('cc_parent',      '',             '', 'Call Center',   '',     13),
    ('cc_monitor',     'cc_parent',    '', 'Live Monitor',  'module', 14),
    ('cc_agents_mgr', 'cc_parent',    '', 'Manage Agents', 'module', 15),
    ('cc_pauses',     'cc_parent',    '', 'Pause Reasons', 'module', 16),
    ('cc_reports',    'cc_parent',    '', 'Reports',       'module', 17),
    ('cc_crm',        'cc_parent',    '', 'CRM',           'module', 18),
    ('cc_report_builder', 'cc_parent', '', 'Report Builder', 'module', 19),
    ('cc_recordings', 'cc_parent',    '', 'Call Recordings', 'module', 20),
    ('cc_tasks',       'cc_parent',    '', 'Tasks',          'module', 21),
    ('cc_crm_settings', 'cc_parent',   '', 'CRM Settings',   'module', 22),
    ('cc_crm_scorecard', 'cc_parent',  '', 'Scorecard',      'module', 23),
    ('cc_crm_automation', 'cc_parent', '', 'Automation',     'module', 24),
    ('cc_crm_selftest', 'cc_parent',   '', 'Frontend Test',  'module', 25),
    ('cc_crm_quotations', 'cc_parent', '', 'Quotations',     'module', 26),
    ('cc_crm_products', 'cc_parent',   '', 'Catalog',        'module', 27),
    ('cc_crm_campaigns', 'cc_parent',  '', 'Campaigns',      'module', 28);
COMMIT;
SQL

# The CRM screens (Customers / Tickets / Sales / Reports) live in their own
# CRM group in this Issabel's menu (not created by this script). When that
# group exists, Tasks belongs there too, right under Tickets — move it and
# shift the following siblings down one place.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Tickets' AND Type = 'module' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Tickets' AND Type = 'module' LIMIT 1)
   AND id <> 'cc_tasks'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Tickets' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Tickets' AND Type = 'module' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Tickets' AND Type = 'module' LIMIT 1) + 1
 WHERE id = 'cc_tasks'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Tickets' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

# CRM Settings belongs in the same CRM group, after Reports (the group's
# last screen). Same pattern: shift the following siblings down one.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Reports' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Reports' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND id <> 'cc_crm_settings'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Reports' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Reports' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Reports' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1) + 1
 WHERE id = 'cc_crm_settings'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Reports' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

# Scorecard belongs in the CRM group too, right after Sales.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND id <> 'cc_crm_scorecard'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1) + 1
 WHERE id = 'cc_crm_scorecard'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

# Automation belongs in the CRM group too, right after Scorecard.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Scorecard' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Scorecard' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND id <> 'cc_crm_automation'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Scorecard' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Scorecard' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Scorecard' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1) + 1
 WHERE id = 'cc_crm_automation'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Scorecard' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

# Frontend Test belongs in the CRM group too, right after Automation.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Automation' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Automation' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND id <> 'cc_crm_selftest'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Automation' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Automation' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Automation' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1) + 1
 WHERE id = 'cc_crm_selftest'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Automation' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

# Quotations belongs in the CRM group too, right after Sales.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND id <> 'cc_crm_quotations'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1) + 1
 WHERE id = 'cc_crm_quotations'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Sales' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

# Catalog belongs in the CRM group too, right after Quotations.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Quotations' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Quotations' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND id <> 'cc_crm_products'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Quotations' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Quotations' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Quotations' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1) + 1
 WHERE id = 'cc_crm_products'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Quotations' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

# Campaigns belongs in the CRM group too, right after Catalog.
sqlite3 "$MENU_DB" <<SQL
UPDATE menu SET order_no = order_no + 1
 WHERE IdParent = (SELECT IdParent FROM menu WHERE Name = 'Catalog' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND order_no > (SELECT order_no FROM menu WHERE Name = 'Catalog' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1)
   AND id <> 'cc_crm_campaigns'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Catalog' AND Type = 'module' AND IdParent <> 'cc_parent');
UPDATE menu SET IdParent = (SELECT IdParent FROM menu WHERE Name = 'Catalog' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1),
       order_no = (SELECT order_no FROM menu WHERE Name = 'Catalog' AND Type = 'module' AND IdParent <> 'cc_parent' LIMIT 1) + 1
 WHERE id = 'cc_crm_campaigns'
   AND EXISTS (SELECT 1 FROM menu WHERE Name = 'Catalog' AND Type = 'module' AND IdParent <> 'cc_parent');
SQL

#-----------------------------------------------------------------------------
# the permissions of the administrator
#-----------------------------------------------------------------------------
# acl_resource (id, name, description), the name is the id of the menu entry.
# acl_group_permission (id, id_action, id_group, id_resource), the action 1 is
# "access" and the group 1 is the administrator.
echo "== the permissions"
# The ids are computed first: $((x + 1)) inside the sql would eat the
# brackets of the statement.
RESOURCE_BASE=$(sqlite3 "$ACL_DB" "SELECT COALESCE(MAX(id), 0) FROM acl_resource;")
PERMISSION_BASE=$(sqlite3 "$ACL_DB" "SELECT COALESCE(MAX(id), 0) FROM acl_group_permission;")
RESOURCE_PARENT=$((RESOURCE_BASE + 1))
RESOURCE_MONITOR=$((RESOURCE_BASE + 2))
RESOURCE_AGENTS=$((RESOURCE_BASE + 3))
RESOURCE_PAUSES=$((RESOURCE_BASE + 4))
RESOURCE_REPORTS=$((RESOURCE_BASE + 5))
RESOURCE_CRM=$((RESOURCE_BASE + 6))
RESOURCE_RB=$((RESOURCE_BASE + 7))
RESOURCE_REC=$((RESOURCE_BASE + 8))
RESOURCE_TASKS=$((RESOURCE_BASE + 9))
RESOURCE_CRM_SETTINGS=$((RESOURCE_BASE + 10))
RESOURCE_SCORECARD=$((RESOURCE_BASE + 11))
RESOURCE_AUTOMATION=$((RESOURCE_BASE + 12))
RESOURCE_SELFTEST=$((RESOURCE_BASE + 13))
RESOURCE_QUOTATIONS=$((RESOURCE_BASE + 14))
RESOURCE_PRODUCTS=$((RESOURCE_BASE + 15))
RESOURCE_CAMPAIGNS=$((RESOURCE_BASE + 16))
PERMISSION_PARENT=$((PERMISSION_BASE + 1))
PERMISSION_MONITOR=$((PERMISSION_BASE + 2))
PERMISSION_AGENTS=$((PERMISSION_BASE + 3))
PERMISSION_PAUSES=$((PERMISSION_BASE + 4))
PERMISSION_REPORTS=$((PERMISSION_BASE + 5))
PERMISSION_CRM=$((PERMISSION_BASE + 6))
PERMISSION_RB=$((PERMISSION_BASE + 7))
PERMISSION_REC=$((PERMISSION_BASE + 8))
PERMISSION_TASKS=$((PERMISSION_BASE + 9))
PERMISSION_CRM_SETTINGS=$((PERMISSION_BASE + 10))
PERMISSION_SCORECARD=$((PERMISSION_BASE + 11))
PERMISSION_AUTOMATION=$((PERMISSION_BASE + 12))
PERMISSION_SELFTEST=$((PERMISSION_BASE + 13))
PERMISSION_QUOTATIONS=$((PERMISSION_BASE + 14))
PERMISSION_PRODUCTS=$((PERMISSION_BASE + 15))
PERMISSION_CAMPAIGNS=$((PERMISSION_BASE + 16))

sqlite3 "$ACL_DB" <<SQL
BEGIN;
DELETE FROM acl_resource WHERE name IN ('cc_parent', 'cc_monitor', 'cc_agents_mgr', 'cc_pauses', 'cc_reports', 'cc_crm', 'cc_report_builder', 'cc_recordings', 'cc_tasks', 'cc_crm_settings', 'cc_crm_scorecard', 'cc_crm_automation', 'cc_crm_selftest', 'cc_crm_quotations', 'cc_crm_products', 'cc_crm_campaigns');
DELETE FROM acl_group_permission WHERE id_resource IN (
    SELECT id FROM acl_resource WHERE name IN ('cc_parent', 'cc_monitor', 'cc_agents_mgr', 'cc_pauses', 'cc_reports', 'cc_crm', 'cc_report_builder', 'cc_recordings', 'cc_tasks', 'cc_crm_settings', 'cc_crm_scorecard', 'cc_crm_automation', 'cc_crm_selftest', 'cc_crm_quotations', 'cc_crm_products', 'cc_crm_campaigns'));
INSERT INTO acl_resource (id, name, description) VALUES
    ($RESOURCE_PARENT, 'cc_parent',      'Call Center'),
    ($RESOURCE_MONITOR, 'cc_monitor',     'Live Monitor'),
    ($RESOURCE_AGENTS, 'cc_agents_mgr', 'Manage Agents'),
    ($RESOURCE_PAUSES, 'cc_pauses',     'Pause Reasons'),
    ($RESOURCE_REPORTS, 'cc_reports',    'Reports'),
    ($RESOURCE_CRM, 'cc_crm',            'CRM'),
    ($RESOURCE_RB, 'cc_report_builder',  'Report Builder'),
    ($RESOURCE_REC, 'cc_recordings',     'Call Recordings'),
    ($RESOURCE_TASKS, 'cc_tasks',          'Tasks'),
    ($RESOURCE_CRM_SETTINGS, 'cc_crm_settings', 'CRM Settings'),
    ($RESOURCE_SCORECARD, 'cc_crm_scorecard', 'Scorecard'),
    ($RESOURCE_AUTOMATION, 'cc_crm_automation', 'Automation'),
    ($RESOURCE_SELFTEST, 'cc_crm_selftest', 'Frontend Test'),
    ($RESOURCE_QUOTATIONS, 'cc_crm_quotations', 'Quotations'),
    ($RESOURCE_PRODUCTS, 'cc_crm_products', 'Catalog'),
    ($RESOURCE_CAMPAIGNS, 'cc_crm_campaigns', 'Campaigns');
INSERT INTO acl_group_permission (id, id_action, id_group, id_resource) VALUES
    ($PERMISSION_PARENT, 1, 1, $RESOURCE_PARENT),
    ($PERMISSION_MONITOR, 1, 1, $RESOURCE_MONITOR),
    ($PERMISSION_AGENTS, 1, 1, $RESOURCE_AGENTS),
    ($PERMISSION_PAUSES, 1, 1, $RESOURCE_PAUSES),
    ($PERMISSION_REPORTS, 1, 1, $RESOURCE_REPORTS),
    ($PERMISSION_CRM, 1, 1, $RESOURCE_CRM),
    ($PERMISSION_RB, 1, 1, $RESOURCE_RB),
    ($PERMISSION_REC, 1, 1, $RESOURCE_REC),
    ($PERMISSION_TASKS, 1, 1, $RESOURCE_TASKS),
    ($PERMISSION_CRM_SETTINGS, 1, 1, $RESOURCE_CRM_SETTINGS),
    ($PERMISSION_SCORECARD, 1, 1, $RESOURCE_SCORECARD),
    ($PERMISSION_AUTOMATION, 1, 1, $RESOURCE_AUTOMATION),
    ($PERMISSION_SELFTEST, 1, 1, $RESOURCE_SELFTEST),
    ($PERMISSION_QUOTATIONS, 1, 1, $RESOURCE_QUOTATIONS),
    ($PERMISSION_PRODUCTS, 1, 1, $RESOURCE_PRODUCTS),
    ($PERMISSION_CAMPAIGNS, 1, 1, $RESOURCE_CAMPAIGNS);
COMMIT;
SQL

#-----------------------------------------------------------------------------
# the result
#-----------------------------------------------------------------------------
echo
echo "== the menu"
sqlite3 -header -column "$MENU_DB" \
    "SELECT id, IdParent, Name, Type, order_no FROM menu WHERE id IN ('cc_parent','cc_monitor','cc_agents_mgr','cc_pauses','cc_reports','cc_crm','cc_report_builder','cc_recordings','cc_tasks','cc_crm_settings','cc_crm_scorecard','cc_crm_automation','cc_crm_selftest') ORDER BY IdParent, order_no;"
echo
echo "== the permissions"
sqlite3 -header -column "$ACL_DB" \
    "SELECT r.id, r.name, a.name AS action, g.name AS grp FROM acl_group_permission gp
     JOIN acl_resource r ON r.id = gp.id_resource
     JOIN acl_action a ON a.id = gp.id_action
     JOIN acl_group g ON g.id = gp.id_group
     WHERE r.name IN ('cc_parent','cc_monitor','cc_agents_mgr','cc_pauses','cc_reports','cc_crm','cc_report_builder','cc_recordings','cc_tasks','cc_crm_settings','cc_crm_scorecard','cc_crm_automation','cc_crm_selftest');"
echo
echo "== the modules"
ls -l "$MODULES_DIR/cc_monitor/index.php" "$MODULES_DIR/cc_agents_mgr/index.php" \
      "$MODULES_DIR/cc_pauses/index.php" "$MODULES_DIR/cc_reports/index.php" \
      "$MODULES_DIR/cc_crm/index.php" "$MODULES_DIR/cc_report_builder/index.php" \
      "$MODULES_DIR/cc_recordings/index.php" \
      "$MODULES_DIR/cc_tasks/index.php" \
      "$MODULES_DIR/cc_crm_settings/index.php" \
      "$MODULES_DIR/cc_crm_scorecard/index.php" \
      "$MODULES_DIR/cc_crm_automation/index.php" \
      "$MODULES_DIR/cc_crm_selftest/index.php"
echo
echo "== done, the sidebar of Issabel has the category Call Center now"
