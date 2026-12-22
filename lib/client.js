/** Settings page: native React controls styled with DSH theme tokens. */
window.__ModuleLoader__.load({
  id: "@local/dsh-passwords",
  factory: require => {
    const module = { exports: {} }, exports = module.exports
    const react = require("react"), { jsx, jsxs, Fragment } = require("react/jsx-runtime")
    const { useState, useEffect, useCallback, useMemo, useRef } = react, h = react.createElement
    const NS = "settings.passwords", SECRET_FIELD = "password", CLIPBOARD_TTL_MS = 30000
    const ACCESS = ["sealed", "readonly", "write", "edit"], REVEAL = ["deny", "ask", "allow"]
    let clipboardClearTimer = null, clipboardPendingValue = null
    const zh = {
      nav: "密码保险库", count: "{n} 个条目", add: "新增条目", addShort: "添加", settings: "权限与工具", createdByModel: "助手创建",
      website: "网址", name: "名称", namePh: "例如 GitHub", account: "账号", accountPh: "用户名或邮箱", password: "密码", passwordPh: "输入密码", keepPh: "留空保留原值", untitled: "未命名条目",
      searchPh: "搜索标题、类型、字段或标签", loading: "正在打开密码保险库…", loadingShort: "加载中…", retry: "重试",
      emptyTitle: "还没有保存的密码", emptyHint: "把网站登录信息加密保存在本机。助手默认只看到掩码，查看明文需经你允许。", emptyAction: "新增第一个条目", noMatches: "没有匹配的条目", clearSearch: "清空搜索",
      edit: "编辑", delete: "删除", deleteConfirm: "删除「{title}」？", deleted: "已删除「{title}」", save: "保存", cancel: "取消", close: "关闭", saved: "已保存",
      copy: "复制", copied: "已复制", reveal: "显示", hide: "隐藏", revealConfirm: "在「{title}」中显示「{field}」的明文？", revealFailed: "读取失败", noFields: "没有字段",
      envOn: "环境变量 ${name} → {field}", envOff: "环境变量 ${name} 已配置，当前暂停注入 → {field}", envActiveHint: "每次执行命令时注入；明文不会进入对话", envInactiveHint: "绑定已保存，但当前权限模式或开关暂停了注入",
      corruptTitle: "密码保险库文件未能加载", corruptHint: "为保护原始数据，插件没有覆盖它。请先备份并检查该文件。", unavailableTitle: "密码保险库暂时不可用", legacyTitle: "发现旧版保险库", legacyHint: "旧版非空保险库仍需原主密码迁移；当前界面不会覆盖它。",
      newTitle: "新增条目", editTitle: "编辑条目", editLoadFailed: "部分已存字段读取失败；这些字段留空保存时会保留原值。",
      kindLogin: "登录凭据", kindApi: "API Key", kindSsh: "SSH", kindSecret: "其他密钥", kindTotp: "两步验证", kindCustom: "自定义", sensHigh: "高（仅本人）",
      settingsTitle: "权限与工具", managedNote: "保险库密钥由 DSH 凭据服务托管，打开即用，无需另设主密码。", localNote: "本地便捷保护：条目字段加密保存；同一系统用户下的进程仍可访问宿主凭据存储。",
      accessTitle: "助手权限", accessHint: "决定助手能对保险库执行哪些操作。新凭据的保存和掩码查看属于只读能力。",
      modeSealed: "封存", modeSealedHint: "助手无工具，也不注入环境变量", modeReadonly: "只读", modeReadonlyHint: "可看掩码、保存新凭据", modeWrite: "可写", modeWriteHint: "另可修改助手创建的条目", modeEdit: "可编辑", modeEditHint: "另可经确认后删除助手创建的条目",
      revealTitle: "允许助手显示明文", revealDeny: "拒绝", revealAsk: "每次询问", revealAllow: "允许", revealHint: "默认每次显示都需你批准。高敏感条目永远不会交给助手。",
      envExport: "允许通过环境变量注入", confirmReveal: "面板显示明文前再次确认", advanced: "隐私与审计", verifyVault: "检查保险库完整性", verifyAudit: "校验审计链", loadAudit: "查看最近审计",
      verifyOk: "全部字段可解密（{n} 条）", verifyBroken: "{n} 个字段解密失败", verifyMeta: "{n} 条元数据完整性校验失败", auditOk: "审计链完整（{n} 条）", auditBroken: "审计链在第 {n} 条断开", auditEmpty: "暂无审计记录",
      policySaved: "权限已更新", closeSettings: "完成",
      loginTitle: "密码保险库", loginSubtitle: "输入密码", loginSite: "网站", loginRemember: "保存到密码保险库",
      loginSubmit: "输入", loginNeedPassword: "请填写密码", loginSaved: "已保存到密码保险库", loginClose: "关闭",
    }
    const en = {
      nav: "Passwords", count: "{n} entries", add: "Add entry", addShort: "Add", settings: "Access & tools", createdByModel: "Assistant-created",
      website: "Website", name: "Name", namePh: "e.g. GitHub", account: "Account", accountPh: "Username or email", password: "password", passwordPh: "Enter a password", keepPh: "Leave blank to keep", untitled: "Untitled entry",
      searchPh: "Search title, kind, fields, or tags", loading: "Opening your vault…", loadingShort: "Loading…", retry: "Retry",
      emptyTitle: "No saved passwords yet", emptyHint: "Keep website logins encrypted on this device. The assistant sees masks by default; revealing plaintext requires your permission.", emptyAction: "Add your first entry", noMatches: "No matching entries", clearSearch: "Clear search",
      edit: "Edit", delete: "Delete", deleteConfirm: "Delete “{title}”?", deleted: "Deleted “{title}”", save: "Save", cancel: "Cancel", close: "Close", saved: "Saved",
      copy: "Copy", copied: "Copied", reveal: "Show", hide: "Hide", revealConfirm: "Show the value of “{field}” for “{title}”?", revealFailed: "Could not reveal", noFields: "No fields",
      envOn: "Environment ${name} → {field}", envOff: "Environment ${name} is paused → {field}", envActiveHint: "Injected for each shell execution; the value stays out of the conversation", envInactiveHint: "The binding is saved, but the current access mode or switch pauses injection",
      corruptTitle: "The vault file could not be loaded", corruptHint: "The original file was left untouched. Back it up and inspect it first.", unavailableTitle: "Password vault is unavailable", legacyTitle: "Legacy vault detected", legacyHint: "A non-empty legacy vault needs its old master passphrase for migration; this UI leaves it untouched.",
      newTitle: "Add entry", editTitle: "Edit entry", editLoadFailed: "Some stored fields could not be loaded; leaving them blank keeps their current values.",
      kindLogin: "Login", kindApi: "API key", kindSsh: "SSH", kindSecret: "Other secret", kindTotp: "Two-factor", kindCustom: "Custom", sensHigh: "High (private)",
      settingsTitle: "Access & tools", managedNote: "The vault key is managed by the DSH credential service. It opens automatically, with no extra master passphrase.", localNote: "Local convenience protection: fields are encrypted on disk; processes running as the same OS user can still reach the host credential store.",
      accessTitle: "Assistant access", accessHint: "Choose what the assistant may do with the vault. Saving new credentials and masked reads count as read-only capabilities.",
      modeSealed: "Sealed", modeSealedHint: "No assistant tools and no environment injection", modeReadonly: "Read-only", modeReadonlyHint: "Masked reads and saving new credentials", modeWrite: "Writable", modeWriteHint: "Also edit entries created by the assistant", modeEdit: "Editable", modeEditHint: "Also delete assistant-created entries after confirmation",
      revealTitle: "Plaintext reveal for the assistant", revealDeny: "Deny", revealAsk: "Ask every time", revealAllow: "Allow", revealHint: "Showing a value asks for your approval by default. High-sensitivity entries are never handed to the assistant.",
      envExport: "Inject through environment variables", confirmReveal: "Confirm before revealing in this panel", advanced: "Privacy & audit", verifyVault: "Check vault integrity", verifyAudit: "Verify audit chain", loadAudit: "Show recent audit",
      verifyOk: "All fields decrypt ({n} entries)", verifyBroken: "{n} fields failed to decrypt", verifyMeta: "{n} metadata checks failed", auditOk: "Audit chain intact ({n} records)", auditBroken: "Audit chain breaks at record {n}", auditEmpty: "No audit records yet",
      policySaved: "Access updated", closeSettings: "Done",
      loginTitle: "Password vault", loginSubtitle: "Enter password", loginSite: "Website", loginRemember: "Save to password vault",
      loginSubmit: "Enter", loginNeedPassword: "Enter a password", loginSaved: "Saved to password vault", loginClose: "Close",
    }
    const Button = ({ variant = "ghost", small, children, type = "button", loading, className = "", ...rest }) => h("button", {
      type, ...rest, className: `pw-btn pw-btn-${variant}${small ? " pw-btn-sm" : ""}${className ? " " + className : ""}`, disabled: rest.disabled || loading,
    }, loading ? h("span", { className: "pw-spinner", "aria-hidden": "true" }) : null, children)
    const Input = ({ as, className = "", ...rest }) => h(as === "textarea" ? "textarea" : as === "select" ? "select" : "input", { ...rest, className: `pw-control ${className}`.trim() })
    function Modal({ open, onClose, title, children, closeLabel = "Close", wide, compact, bare }) {
      const ref = useRef(null)
      useEffect(() => {
        const d = ref.current
        if (!open || !d) return undefined
        if (!d.open) d.showModal?.()
        return () => { if (d.open) d.close?.() }
      }, [open])
      if (!open) return null
      return h("dialog", {
        ref, className: "pw-dialog" + (wide ? " pw-dialog-wide" : "") + (compact ? " pw-dialog-compact" : ""), "aria-label": title,
        onCancel: e => { e.preventDefault(); onClose?.() }, onClick: e => { if (e.target === e.currentTarget) onClose?.() },
      }, ...(bare ? [] : [h("div", { className: "pw-dialog-head", key: "head" },
        h("h2", null, title), h("button", { type: "button", className: "pw-x", onClick: onClose, "aria-label": closeLabel, title: closeLabel, children: "×" }),
      )]), h("div", { className: "pw-dialog-body" }, children))
    }
    function LockMark({ size = 34 }) {
      return h("svg", { width: size, height: size, viewBox: "0 0 36 36", fill: "none", "aria-hidden": "true" },
        h("path", { d: "M11 16.5v-3a7 7 0 0 1 14 0v3", stroke: "currentColor", strokeWidth: "2.4", strokeLinecap: "round" }),
        h("rect", { x: "9", y: "15", width: "18", height: "14", rx: "4", fill: "currentColor", opacity: ".16" }),
        h("rect", { x: "9", y: "15", width: "18", height: "14", rx: "4", stroke: "currentColor", strokeWidth: "2.2" }),
        h("circle", { cx: "18", cy: "21.5", r: "1.8", fill: "currentColor" }),
        h("path", { d: "M18 23v3", stroke: "currentColor", strokeWidth: "2.2", strokeLinecap: "round" }))
    }
    function EyeIcon({ open }) {
      return jsx("svg", { width: 18, height: 18, viewBox: "0 0 24 24", fill: "none", "aria-hidden": "true", children:
        jsxs(Fragment, { children: [
          jsx("path", { d: "M2.5 12s3.5-5.5 9.5-5.5S21.5 12 21.5 12 18 17.5 12 17.5 2.5 12 2.5 12Z", stroke: "currentColor", strokeWidth: "1.7", strokeLinecap: "round", strokeLinejoin: "round" }),
          jsx("circle", { cx: "12", cy: "12", r: open ? "3.1" : "2.2", stroke: "currentColor", strokeWidth: "1.7" }),
          !open && jsx("path", { d: "m4 20 16-16", stroke: "currentColor", strokeWidth: "1.7", strokeLinecap: "round" }),
        ] }) })
    }
    function injectStyles() {
      if (typeof document === "undefined") return () => {}
      document.getElementById("passwords-style")?.remove()
      const css = `
.pw-shell{width:100%;max-width:860px;display:flex;flex-direction:column;gap:14px;color:var(--dsw-alias-label-primary);box-sizing:border-box}
.pw-head{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.pw-heading{display:flex;align-items:center;gap:10px;min-width:0}
.pw-heading-icon{width:34px;height:34px;border-radius:10px;display:grid;place-items:center;color:var(--dsw-alias-brand-primary);background:color-mix(in srgb,var(--dsw-alias-brand-primary) 10%,transparent)}
.pw-heading h2{margin:0;font-size:21px;line-height:1.25;font-weight:650;letter-spacing:-.01em}.pw-count{color:var(--dsw-alias-label-secondary);font-size:12px;white-space:nowrap}.pw-actions{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.pw-toolbar{display:flex;align-items:center;gap:8px}.pw-search{position:relative;flex:1;min-width:180px}.pw-search .pw-control{width:100%;height:40px;padding-left:34px;background:var(--dsw-alias-bg-layer-1);border-color:var(--dsw-alias-border-l1);border-radius:11px}
.pw-search-icon{position:absolute;left:12px;top:50%;transform:translateY(-50%);width:14px;height:14px;color:var(--dsw-alias-label-secondary);pointer-events:none}
.pw-list{display:flex;flex-direction:column;gap:8px}.pw-entry{border:1px solid var(--dsw-alias-border-l1);border-radius:12px;background:var(--dsw-alias-bg-layer-1);padding:13px 14px;display:flex;flex-direction:column;gap:9px;transition:border-color .15s,background .15s;animation:pw-in .16s ease-out}
.pw-entry:hover{border-color:var(--dsw-alias-border-l2);background:var(--dsw-alias-bg-layer-2)}@keyframes pw-in{from{opacity:0;transform:translateY(2px)}to{opacity:1;transform:none}}
.pw-entry-head{display:flex;align-items:flex-start;justify-content:space-between;gap:10px}.pw-entry-title{display:flex;align-items:center;gap:7px;flex-wrap:wrap;min-width:0}.pw-entry-title h3{margin:0;font-size:15px;font-weight:620;line-height:1.35;overflow-wrap:anywhere}
.pw-badge{display:inline-flex;align-items:center;gap:4px;padding:2px 7px;border-radius:6px;border:1px solid var(--dsw-alias-border-l2);font-size:11px;line-height:16px;color:var(--dsw-alias-label-secondary);background:var(--dsw-alias-bg-base);white-space:nowrap}
.pw-badge-high{color:var(--dsw-alias-state-error-primary);border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 45%,transparent)}.pw-badge-model{border-style:dashed}
.pw-badge-env{color:var(--dsw-alias-brand-primary);border-color:color-mix(in srgb,var(--dsw-alias-brand-primary) 35%,transparent);overflow-wrap:anywhere;white-space:normal}.pw-badge-env.is-off{color:var(--dsw-alias-label-secondary);border-color:var(--dsw-alias-border-l1)}
.pw-fields{display:flex;flex-direction:column;gap:6px;border-top:1px solid var(--dsw-alias-border-l1);padding-top:9px}.pw-field{display:flex;align-items:center;gap:8px;min-height:28px;flex-wrap:wrap}.pw-field-name{width:112px;flex:none;color:var(--dsw-alias-label-secondary);font-size:12px;overflow-wrap:anywhere}
.pw-field-value{min-width:0;flex:1 1 150px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px;overflow-wrap:anywhere;user-select:all}.pw-field-tools{display:flex;gap:2px;margin-left:auto;flex:none}
.pw-empty{border:1px dashed var(--dsw-alias-border-l2);border-radius:14px;padding:36px 20px;display:flex;flex-direction:column;align-items:center;gap:8px;text-align:center;background:var(--dsw-alias-bg-layer-1)}
.pw-empty-icon{width:52px;height:52px;border-radius:14px;display:grid;place-items:center;color:var(--dsw-alias-label-secondary);background:var(--dsw-alias-bg-layer-2);margin-bottom:2px}.pw-empty h3{margin:0;font-size:16px;font-weight:620}
.pw-empty p{margin:0;max-width:460px;color:var(--dsw-alias-label-secondary);font-size:13px;line-height:1.6}.pw-empty .pw-btn{margin-top:6px}.pw-note{margin:0;color:var(--dsw-alias-label-secondary);font-size:12px;line-height:1.55}.pw-alert{color:var(--dsw-alias-state-error-primary);font-size:12px;line-height:1.5}
.pw-status{border:1px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-layer-1);border-radius:12px;padding:16px;display:flex;gap:10px;align-items:flex-start}.pw-status.is-danger{border-color:color-mix(in srgb,var(--dsw-alias-state-error-primary) 45%,transparent)}
.pw-status-icon{color:var(--dsw-alias-label-secondary);flex:none;margin-top:1px}.pw-status.is-danger .pw-status-icon{color:var(--dsw-alias-state-error-primary)}.pw-status h3{margin:0 0 3px;font-size:14px;font-weight:620}.pw-status p{margin:0;color:var(--dsw-alias-label-secondary);font-size:12px;line-height:1.55;overflow-wrap:anywhere}
.pw-btn{appearance:none;min-height:34px;padding:0 12px;border-radius:8px;border:1px solid transparent;display:inline-flex;align-items:center;justify-content:center;gap:6px;font:inherit;font-size:13px;line-height:1;font-weight:540;white-space:nowrap;cursor:pointer;color:var(--dsw-alias-label-primary);background:transparent;transition:background .12s,border-color .12s,opacity .12s,color .12s}
.pw-btn-sm{min-height:28px;padding:0 8px;font-size:12px;border-radius:7px}.pw-btn:focus-visible,.pw-x:focus-visible,.pw-link:focus-visible,.pw-eye:focus-visible{outline:2px solid var(--dsw-alias-brand-primary);outline-offset:2px}.pw-btn:disabled{opacity:.45;cursor:not-allowed}
.pw-btn-primary{background:var(--dsw-alias-brand-primary);color:var(--dsw-alias-bg-base);border-color:var(--dsw-alias-brand-primary)}.pw-btn-primary:hover:not(:disabled){opacity:.88}.pw-btn-secondary{background:var(--dsw-alias-bg-layer-2);border-color:var(--dsw-alias-border-l2)}.pw-btn-secondary:hover:not(:disabled),.pw-btn-ghost:hover:not(:disabled){background:var(--dsw-alias-bg-layer-2);border-color:var(--dsw-alias-border-l2)}.pw-btn-ghost{color:var(--dsw-alias-label-secondary)}.pw-btn-ghost:hover:not(:disabled){color:var(--dsw-alias-label-primary)}.pw-btn-danger{color:var(--dsw-alias-state-error-primary)}
.pw-link{appearance:none;background:transparent;border:0;padding:2px 0;color:var(--dsw-alias-brand-primary);font:inherit;font-size:12px;cursor:pointer}.pw-link:hover{text-decoration:underline}.pw-x{width:30px;height:30px;border:0;border-radius:8px;background:transparent;color:var(--dsw-alias-label-secondary);font-size:21px;line-height:1;cursor:pointer}.pw-x:hover{background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary)}
.pw-dialog{border:1px solid var(--dsw-alias-border-l2);border-radius:16px;padding:0;width:min(620px,calc(100vw - 24px));max-height:min(88vh,800px);overflow:auto;background:var(--dsw-alias-bg-overlay);color:var(--dsw-alias-label-primary);box-shadow:0 18px 48px color-mix(in srgb,var(--dsw-alias-label-primary) 22%,transparent)}
.pw-dialog-wide{width:min(690px,calc(100vw - 24px))}.pw-dialog-compact{width:min(550px,calc(100vw - 24px));border-radius:18px}.pw-dialog-compact .pw-dialog-body{padding:18px}.pw-dialog::backdrop{background:color-mix(in srgb,var(--dsw-alias-label-primary) 26%,transparent)}
.pw-dialog-head{position:sticky;top:0;z-index:2;display:flex;align-items:center;justify-content:space-between;gap:12px;padding:14px 18px;border-bottom:1px solid var(--dsw-alias-border-l1);background:var(--dsw-alias-bg-overlay)}.pw-dialog-head h2{margin:0;font-size:16px;font-weight:630}.pw-dialog-body{padding:16px 18px 18px}
.pw-form{display:flex;flex-direction:column;gap:13px}.pw-control{box-sizing:border-box;width:100%;min-width:0;min-height:36px;padding:6px 10px;border:1px solid var(--dsw-alias-border-l2);border-radius:8px;background:var(--dsw-alias-bg-base);color:var(--dsw-alias-label-primary);font:inherit;font-size:13px;outline:none}.pw-control::placeholder{color:var(--dsw-alias-label-secondary);opacity:.72}.pw-control:focus-visible{border-color:var(--dsw-alias-brand-primary);outline:2px solid var(--dsw-alias-brand-primary);outline-offset:1px}
.pw-hint{margin:-4px 0 0;color:var(--dsw-alias-label-secondary);font-size:11px;line-height:1.5}.pw-dialog-foot{display:flex;justify-content:flex-end;gap:8px;padding-top:3px}.pw-form-sheet{display:flex;flex-direction:column;padding:0 18px;border-radius:15px;background:var(--dsw-alias-bg-layer-1)}
.pw-form-row{display:grid;grid-template-columns:72px minmax(0,1fr);align-items:center;gap:14px;min-height:58px;border-bottom:1px solid var(--dsw-alias-border-l1);color:var(--dsw-alias-label-primary);font-size:14px}.pw-form-row:last-child{border-bottom:0}.pw-form-row>span:first-child{font-weight:500}
.pw-form-row .pw-control{min-height:40px;padding:7px 12px;border-color:transparent;border-radius:12px;background:var(--dsw-alias-bg-layer-2);font-size:14px}.pw-form-row .pw-control:hover{border-color:var(--dsw-alias-border-l2)}.pw-form-loading{min-height:230px;display:grid;place-items:center;color:var(--dsw-alias-label-secondary);font-size:12px}
.pw-secret-wrap{position:relative;display:block}.pw-secret-wrap .pw-control{width:100%;padding-right:42px}.pw-eye{position:absolute;right:5px;top:50%;transform:translateY(-50%);width:32px;height:32px;display:grid;place-items:center;border:0;border-radius:8px;background:transparent;color:var(--dsw-alias-label-secondary);cursor:pointer}.pw-eye:hover{background:var(--dsw-alias-bg-base);color:var(--dsw-alias-label-primary)}.pw-form-foot{display:flex;justify-content:flex-end;gap:8px;padding-top:4px}
.pw-more{border-top:1px solid var(--dsw-alias-border-l1);padding-top:11px}.pw-more summary{cursor:pointer;color:var(--dsw-alias-label-secondary);font-size:12px;font-weight:560;user-select:none}.pw-more summary:hover{color:var(--dsw-alias-label-primary)}
.pw-access-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin-top:9px}.pw-radio{display:flex;gap:8px;align-items:flex-start;padding:10px;border:1px solid var(--dsw-alias-border-l1);border-radius:10px;background:var(--dsw-alias-bg-base);cursor:pointer}.pw-radio:hover{border-color:var(--dsw-alias-border-l2)}.pw-radio.sel{border-color:var(--dsw-alias-brand-primary);background:color-mix(in srgb,var(--dsw-alias-brand-primary) 8%,transparent)}
.pw-radio input{margin-top:3px;accent-color:var(--dsw-alias-brand-primary)}.pw-radio b{display:block;font-size:13px;font-weight:600;color:var(--dsw-alias-label-primary)}.pw-radio small{display:block;margin-top:2px;color:var(--dsw-alias-label-secondary);font-size:11px;line-height:1.45}.pw-settings-section{display:flex;flex-direction:column;gap:10px;padding-bottom:14px;border-bottom:1px solid var(--dsw-alias-border-l1)}.pw-settings-section:last-child{border-bottom:0;padding-bottom:0}.pw-settings-section h3{margin:0;font-size:14px;font-weight:630}
.pw-inline-select{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.pw-inline-select .pw-control{width:auto;min-width:160px}.pw-toggles{display:flex;flex-direction:column;gap:9px}.pw-toggle{display:flex;gap:8px;align-items:flex-start;color:var(--dsw-alias-label-primary);font-size:12px;line-height:1.5;cursor:pointer}.pw-toggle input{margin-top:2px;accent-color:var(--dsw-alias-brand-primary)}
.pw-audit{max-height:190px;overflow:auto;border:1px solid var(--dsw-alias-border-l1);border-radius:9px;background:var(--dsw-alias-bg-base)}.pw-audit-row{display:flex;align-items:baseline;gap:8px;padding:6px 9px;border-bottom:1px solid var(--dsw-alias-border-l1);font-size:11px;color:var(--dsw-alias-label-secondary)}.pw-audit-row:last-child{border-bottom:0}.pw-audit-row time{white-space:nowrap}.pw-audit-row b{color:var(--dsw-alias-label-primary);font-weight:560;white-space:nowrap}.pw-audit-row span{min-width:0;overflow-wrap:anywhere}
.pw-check-result{font-size:12px;line-height:1.5;color:var(--dsw-alias-label-secondary)}.pw-check-result.ok{color:var(--dsw-alias-state-success-primary)}.pw-check-result.bad{color:var(--dsw-alias-state-error-primary)}.pw-spinner{width:12px;height:12px;border-radius:50%;border:2px solid currentColor;border-right-color:transparent;display:inline-block;animation:pw-spin .7s linear infinite}@keyframes pw-spin{to{transform:rotate(360deg)}}
.pw-toast{position:fixed;left:50%;bottom:26px;transform:translateX(-50%);z-index:50;padding:8px 14px;border-radius:9px;background:var(--dsw-alias-label-primary);color:var(--dsw-alias-bg-base);font-size:12px;box-shadow:0 8px 24px color-mix(in srgb,var(--dsw-alias-label-primary) 20%,transparent)}
.pw-login-layer{position:fixed;inset:0;z-index:60;display:flex;align-items:center;justify-content:center;padding:20px;background:color-mix(in srgb,var(--dsw-alias-label-primary) 24%,transparent);pointer-events:auto}
.pw-login-card{position:relative;box-sizing:border-box;width:min(540px,calc(100vw - 24px));max-height:calc(100vh - 24px);overflow:auto;border-radius:24px;background:var(--dsw-alias-bg-overlay);color:var(--dsw-alias-label-primary);border:1px solid var(--dsw-alias-border-l2);box-shadow:0 30px 80px color-mix(in srgb,var(--dsw-alias-label-primary) 22%,transparent);padding:14px 20px 18px}
.pw-login-x{position:absolute;top:10px;right:10px;width:32px;height:32px;border:0;border-radius:999px;background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-secondary);font-size:20px;line-height:1;cursor:pointer}.pw-login-x:hover{color:var(--dsw-alias-label-primary)}
.pw-login-hero{display:flex;flex-direction:column;align-items:center;text-align:center;gap:3px;padding:16px 0 18px}.pw-login-badge{width:50px;height:50px;border-radius:15px;display:grid;place-items:center;background:var(--dsw-alias-bg-layer-2);color:var(--dsw-alias-label-primary);margin-bottom:6px}
.pw-login-hero h2{margin:0;font-size:23px;font-weight:680;line-height:1.25;letter-spacing:-.01em}.pw-login-hero p{margin:0;color:var(--dsw-alias-label-secondary);font-size:15px}
.pw-login-form{display:flex;flex-direction:column}.pw-login-sheet{display:flex;flex-direction:column;border-radius:18px;background:var(--dsw-alias-bg-layer-1);padding:0 14px}
.pw-login-row{display:flex;flex-direction:column;gap:2px;padding:9px 0;border-bottom:1px solid var(--dsw-alias-border-l1);cursor:text}.pw-login-row:last-child{border-bottom:0}
.pw-login-row>span:first-child{font-size:12px;font-weight:620;line-height:1.4;color:var(--dsw-alias-label-primary)}
.pw-login-row .pw-control{min-height:30px;padding:0;border-color:transparent;border-radius:8px;background:transparent;font-size:15px;font-weight:500}.pw-login-row .pw-control:hover,.pw-login-row .pw-control:focus-visible{border-color:transparent;outline:none}
.pw-login-row .pw-secret-wrap .pw-control{padding-right:40px}
.pw-login-check{display:flex;align-items:center;gap:7px;margin:12px 2px 4px;font-size:13px;cursor:pointer}.pw-login-check input{accent-color:var(--dsw-alias-brand-primary)}
.pw-login-actions{display:flex;gap:10px;margin-top:8px}.pw-login-actions .pw-login-btn{flex:1;min-height:44px;border-radius:999px;font-size:14px;font-weight:600}
@media(max-width:640px){.pw-head{align-items:flex-start}.pw-actions{width:100%}.pw-access-grid{grid-template-columns:1fr}.pw-field-name{width:100%}.pw-field-tools{margin-left:0}}@media(prefers-reduced-motion:reduce){.pw-entry,.pw-spinner{animation:none;transition:none}}
`
      const el = document.createElement("style")
      el.id = "passwords-style"; el.textContent = css; document.head.appendChild(el)
      return () => { if (el.isConnected) el.remove() }
    }
    async function copySecret(value) {
      await navigator.clipboard.writeText(value)
      if (clipboardClearTimer !== null) clearTimeout(clipboardClearTimer)
      clipboardPendingValue = value
      clipboardClearTimer = setTimeout(() => {
        clipboardClearTimer = null; clipboardPendingValue = null
        try { navigator.clipboard.readText().then(cur => { if (cur === value) navigator.clipboard.writeText("").catch(() => {}) }).catch(() => {}) } catch { /* unavailable */ }
      }, CLIPBOARD_TTL_MS)
    }
    const kindLabel = (t, k) => ({ login: t("kindLogin"), "api-key": t("kindApi"), ssh: t("kindSsh"), secret: t("kindSecret"), totp: t("kindTotp"), custom: t("kindCustom") }[k] ?? k)
    const replaceN = (text, n) => text.replace("{n}", String(n))
    const isPlainField = name => ["username", "url", "host", "label"].includes(name)
    function FieldRow({ t, api, entry, name, requireConfirm }) {
      const plain = isPlainField(name)
      const [shown, setShown] = useState(false), [pending, setPending] = useState(false), [value, setValue] = useState(null), [error, setError] = useState(""), [copied, setCopied] = useState(false)
      useEffect(() => { if (!copied) return undefined; const id = setTimeout(() => setCopied(false), 1600); return () => clearTimeout(id) }, [copied])
      async function reveal() {
        setPending(true); setError("")
        try { const r = await api.reveal(entry.id, name); if (r.ok) setValue(String(r.value ?? "")); else { setValue(null); setError(String(r.error ?? t("revealFailed"))) } }
        catch (e) { setValue(null); setError(String(e?.message ?? t("revealFailed"))) } finally { setPending(false) }
      }
      async function copy() {
        setError("")
        try { const r = await api.reveal(entry.id, name); if (!r.ok) throw new Error(String(r.error ?? t("revealFailed"))); await copySecret(String(r.value ?? "")); setCopied(true) }
        catch (e) { setError(String(e?.message ?? t("revealFailed"))) }
      }
      const confirmThen = fn => { if (plain || requireConfirm === false || window.confirm(t("revealConfirm").replace("{field}", name).replace("{title}", entry.title))) fn() }
      const context = " " + name + " — " + entry.title
      return jsxs("div", { className: "pw-field", children: [
        jsx("span", { className: "pw-field-name", children: name }),
        error ? jsx("span", { className: "pw-field-value pw-alert", role: "alert", children: error })
          : shown ? jsx("span", { className: "pw-field-value", children: pending ? "…" : value ?? "—" })
            : jsx("span", { className: "pw-field-value", style: { color: "var(--dsw-alias-label-secondary)" }, children: "••••••••" }),
        jsxs("span", { className: "pw-field-tools", children: [
          jsx(Button, { small: true, "aria-label": (shown ? t("hide") : t("reveal")) + context, onClick: () => shown ? (setShown(false), setValue(null), setError("")) : confirmThen(() => { setShown(true); reveal() }), children: shown ? t("hide") : t("reveal") }),
          jsx(Button, { small: true, "aria-label": t("copy") + context, onClick: () => {
            if (shown && value !== null && !error) copySecret(value).then(() => setCopied(true)).catch(e => setError(String(e?.message ?? e)))
            else confirmThen(copy)
          }, children: copied ? t("copied") : t("copy") }),
        ] }),
      ] })
    }
    const EntryCard = ({ t, api, entry, injectionActive, requireConfirm, busy, onEdit, onDelete }) => jsxs("article", { className: "pw-entry", children: [
      jsxs("div", { className: "pw-entry-head", children: [
        jsxs("div", { className: "pw-entry-title", children: [
          jsx("h3", { children: entry.title }), jsx("span", { className: "pw-badge", children: kindLabel(t, entry.kind) }),
          entry.sensitivity === "high" && jsx("span", { className: "pw-badge pw-badge-high", children: t("sensHigh") }),
          (entry.tags ?? []).includes("model") && jsx("span", { className: "pw-badge pw-badge-model", children: t("createdByModel") }),
        ] }),
        jsxs("div", { className: "pw-actions", children: [
          jsx(Button, { small: true, disabled: busy, onClick: () => onEdit(entry), "aria-label": t("edit") + " " + entry.title, children: t("edit") }),
          jsx(Button, { small: true, variant: "danger", disabled: busy, onClick: () => onDelete(entry), "aria-label": t("delete") + " " + entry.title, children: t("delete") }),
        ] }),
      ] }),
      entry.env && jsx("span", { className: "pw-badge pw-badge-env" + (injectionActive ? "" : " is-off"), title: injectionActive ? t("envActiveHint") : t("envInactiveHint"), children: (injectionActive ? t("envOn") : t("envOff")).replace("{name}", entry.env).replace("{field}", entry.envField ?? "?") }),
      jsx("div", { className: "pw-fields", children: (entry.fields ?? []).filter(f => f !== "__notes__").length === 0
        ? jsx("span", { className: "pw-note", children: t("noFields") })
        : (entry.fields ?? []).filter(f => f !== "__notes__").map(f => jsx(FieldRow, { t, api, entry, name: f, requireConfirm }, f)) }),
    ] })
    function primarySecretField(entry) {
      if (!entry) return SECRET_FIELD
      const fields = (entry.fields ?? []).filter(name => !name.startsWith("__"))
      if (entry.env && entry.envField && fields.includes(entry.envField)) return entry.envField
      for (const name of ["apiKey", SECRET_FIELD, "secret", "token", "accessToken", "privateKey", "totp"]) if (fields.includes(name)) return name
      return fields.find(name => !["username", "email", "account", "login", "url", "host", "name", "label", "notes", "envField"].includes(name)) ?? SECRET_FIELD
    }
    function buildEntryFields(form, loadedFields, isNew, secretField = SECRET_FIELD) {
      const fields = {}
      for (const name of ["url", "username"]) {
        const value = String(form[name] ?? "")
        if (value.trim()) fields[name] = value
        else if (!isNew && loadedFields.has(name)) fields[name] = null
      }
      if (String(form.secret ?? "") !== "") fields[secretField] = form.secret
      return fields
    }
    function EntryEditor({ t, api, entry, onClose, onSaved }) {
      const isNew = !entry, secretField = primarySecretField(entry)
      const [form, setForm] = useState({ url: "", name: entry?.title ?? "", username: "", secret: "" })
      const [loading, setLoading] = useState(!isNew), [loadedFields, setLoadedFields] = useState(() => new Set())
      const [showPassword, setShowPassword] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState("")
      const set = (key, value) => setForm(f => ({ ...f, [key]: value }))
      useEffect(() => {
        if (isNew) { setLoading(false); return undefined }
        let dead = false
        ;(async () => {
          try {
            const next = {}, loaded = new Set(); let failed = 0
            for (const name of ["url", "username"]) {
              if (!(entry.fields ?? []).includes(name)) continue
              const r = await api.reveal(entry.id, name)
              if (r.ok) { next[name] = String(r.value ?? ""); loaded.add(name) } else failed++
            }
            if (!dead) { setForm(f => ({ ...f, ...next })); setLoadedFields(loaded); if (failed) setError(t("editLoadFailed")) }
          } catch (e) { if (!dead) setError(String(e?.message ?? e)) } finally { if (!dead) setLoading(false) }
        })()
        return () => { dead = true }
      }, [entry?.id])
      function derivedTitle() {
        if (form.name.trim()) return form.name.trim()
        const raw = form.url.trim()
        if (!raw) return t("untitled")
        try { return new URL(raw).hostname } catch { return raw }
      }
      async function submit(event) {
        event?.preventDefault?.()
        if (busy || loading) return
        setError(""); setBusy(true)
        try {
          const fields = buildEntryFields(form, loadedFields, isNew, secretField)
          if (isNew) await api.add(derivedTitle(), "login", "normal", "", "", [], fields, "")
          else await api.update(entry.id, { title: derivedTitle(), fields })
          await onSaved()
        } catch (e) { setError(String(e?.message ?? e)) } finally { setBusy(false) }
      }
      return jsx(Modal, { open: true, onClose, closeLabel: t("close"), title: isNew ? t("newTitle") : t("editTitle"), compact: true, bare: true, children:
        jsxs("form", { className: "pw-form", onSubmit: submit, children: [
          loading ? jsx("div", { className: "pw-form-loading", role: "status", children: t("loadingShort") })
            : jsxs("div", { className: "pw-form-sheet", children: [
              jsxs("label", { className: "pw-form-row", children: [jsx("span", { children: t("website") }), jsx(Input, { type: "url", value: form.url, placeholder: "https://", autoFocus: true, autoComplete: "url", onChange: e => set("url", e.target.value) })] }),
              jsxs("label", { className: "pw-form-row", children: [jsx("span", { children: t("name") }), jsx(Input, { value: form.name, placeholder: t("namePh"), autoComplete: "off", onChange: e => set("name", e.target.value) })] }),
              jsxs("label", { className: "pw-form-row", children: [jsx("span", { children: t("account") }), jsx(Input, { value: form.username, placeholder: t("accountPh"), autoComplete: "username", onChange: e => set("username", e.target.value) })] }),
              jsxs("label", { className: "pw-form-row", children: [jsx("span", { children: t("password") }), jsxs("span", { className: "pw-secret-wrap", children: [
                jsx(Input, { type: showPassword ? "text" : "password", value: form.secret, placeholder: isNew ? t("passwordPh") : t("keepPh"), autoComplete: "new-password", onChange: e => set("secret", e.target.value) }),
                jsx("button", { type: "button", className: "pw-eye", onClick: () => setShowPassword(v => !v), "aria-label": showPassword ? t("hide") : t("reveal"), title: showPassword ? t("hide") : t("reveal"), children: jsx(EyeIcon, { open: showPassword }) }),
              ] })] }),
            ] }),
          error && jsx("div", { className: "pw-alert", role: "alert", children: error }),
          jsxs("div", { className: "pw-form-foot", children: [
            jsx(Button, { variant: "secondary", disabled: busy, onClick: onClose, children: t("cancel") }),
            jsx(Button, { variant: "primary", type: "submit", loading: busy, disabled: loading, children: isNew ? t("addShort") : t("save") }),
          ] }),
        ] }) })
    }
    function SettingsModal({ t, api, policy, onClose, onPolicy, onToast }) {
      const [busy, setBusy] = useState(false), [audit, setAudit] = useState(null), [check, setCheck] = useState(null), [vaultCheck, setVaultCheck] = useState(null), [auditError, setAuditError] = useState(""), [checkError, setCheckError] = useState("")
      async function updatePolicy(patch) {
        if (busy) return
        setBusy(true)
        try {
          const next = await api.setPolicy(patch.accessMode ?? null, typeof patch.autoCapture === "boolean" ? patch.autoCapture : null, typeof patch.totpViaModel === "boolean" ? patch.totpViaModel : null, typeof patch.envExport === "boolean" ? patch.envExport : null, patch.modelReveal ?? null, typeof patch.revealRequiresConfirm === "boolean" ? patch.revealRequiresConfirm : null)
          onPolicy(next); onToast(t("policySaved"))
        } catch (e) { onToast(String(e?.message ?? e)) } finally { setBusy(false) }
      }
      const modeText = { sealed: [t("modeSealed"), t("modeSealedHint")], readonly: [t("modeReadonly"), t("modeReadonlyHint")], write: [t("modeWrite"), t("modeWriteHint")], edit: [t("modeEdit"), t("modeEditHint")] }
      return jsx(Modal, { open: true, onClose, closeLabel: t("close"), title: t("settingsTitle"), wide: true, children:
        jsxs("div", { className: "pw-form", children: [
          jsxs("div", { className: "pw-status", children: [jsx("span", { className: "pw-status-icon", children: jsx(LockMark, { size: 22 }) }), jsxs("div", { children: [jsx("p", { className: "pw-note", children: t("managedNote") }), jsx("p", { className: "pw-hint", style: { marginTop: 4 }, children: t("localNote") })] })] }),
          jsxs("section", { className: "pw-settings-section", children: [
            jsx("h3", { children: t("accessTitle") }), jsx("p", { className: "pw-note", children: t("accessHint") }),
            jsx("div", { className: "pw-access-grid", children: ACCESS.map(mode => jsxs("label", { className: "pw-radio" + (policy.accessMode === mode ? " sel" : ""), children: [
              jsx("input", { type: "radio", name: "pw-access-mode", checked: policy.accessMode === mode, disabled: busy, onChange: () => updatePolicy({ accessMode: mode }) }),
              jsxs("span", { children: [jsx("b", { children: modeText[mode][0] }), jsx("small", { children: modeText[mode][1] })] }),
            ] }, mode)) }),
          ] }),
          jsxs("section", { className: "pw-settings-section", children: [
            jsxs("label", { className: "pw-inline-select", children: [
              jsx("span", { children: jsxs(Fragment, { children: [jsx("b", { style: { fontSize: 13 }, children: t("revealTitle") }), jsx("div", { className: "pw-note", children: t("revealHint") })] }) }),
              jsx(Input, { as: "select", value: policy.modelReveal ?? "ask", disabled: busy, onChange: e => updatePolicy({ modelReveal: e.target.value }), children: REVEAL.map(r => jsx("option", { value: r, children: r === "deny" ? t("revealDeny") : r === "ask" ? t("revealAsk") : t("revealAllow") }, r)) }),
            ] }),
            jsxs("div", { className: "pw-toggles", children: [
              jsxs("label", { className: "pw-toggle", children: [jsx("input", { type: "checkbox", checked: policy.envExport !== false, disabled: busy, onChange: e => updatePolicy({ envExport: e.target.checked }) }), t("envExport")] }),
              jsxs("label", { className: "pw-toggle", children: [jsx("input", { type: "checkbox", checked: policy.revealRequiresConfirm !== false, disabled: busy, onChange: e => updatePolicy({ revealRequiresConfirm: e.target.checked }) }), t("confirmReveal")] }),
            ] }),
          ] }),
          jsxs("section", { className: "pw-settings-section", children: [
            jsxs("details", { className: "pw-more", style: { borderTop: 0, paddingTop: 0 }, children: [jsx("summary", { children: t("advanced") }), jsxs("div", { className: "pw-form", style: { marginTop: 12 }, children: [
              jsxs("div", { className: "pw-actions", children: [
                jsx(Button, { small: true, variant: "secondary", onClick: async () => {
                  try {
                    const r = await api.verifyVault()
                    if (r.ok) setVaultCheck({ ok: true, text: replaceN(t("verifyOk"), r.total) })
                    else if (r.broken?.length) setVaultCheck({ ok: false, text: replaceN(t("verifyBroken"), r.broken.length) })
                    else if (r.metadata && !r.metadata.ok) setVaultCheck({ ok: false, text: replaceN(t("verifyMeta"), r.metadata.broken.length) })
                    else setVaultCheck({ ok: false, text: String(r.error ?? t("revealFailed")) })
                  } catch (e) { setVaultCheck({ ok: false, text: String(e?.message ?? e) }) }
                }, children: t("verifyVault") }),
                jsx(Button, { small: true, variant: "secondary", onClick: async () => {
                  setCheckError("")
                  try { const r = await api.verifyAudit(); setCheck({ valid: r.valid, count: r.count, brokenAt: r.brokenAt }) } catch (e) { setCheck(null); setCheckError(String(e?.message ?? e)) }
                }, children: t("verifyAudit") }),
                jsx(Button, { small: true, variant: "secondary", onClick: async () => {
                  setAuditError("")
                  try { setAudit(await api.recentAudit(30)) } catch (e) { setAudit(null); setAuditError(String(e?.message ?? e)) }
                }, children: t("loadAudit") }),
              ] }),
              vaultCheck && jsx("div", { className: "pw-check-result " + (vaultCheck.ok ? "ok" : "bad"), role: "status", children: vaultCheck.text }),
              checkError && jsx("div", { className: "pw-alert", role: "alert", children: checkError }),
              check && jsx("div", { className: "pw-check-result " + (check.valid ? "ok" : "bad"), role: "status", children: check.valid ? replaceN(t("auditOk"), check.count) : replaceN(t("auditBroken"), check.brokenAt + 1) }),
              auditError && jsx("div", { className: "pw-alert", role: "alert", children: auditError }),
              audit && (audit.length === 0 ? jsx("div", { className: "pw-note", children: t("auditEmpty") }) : jsx("div", { className: "pw-audit", children: audit.map((r, i) => jsxs("div", { className: "pw-audit-row", children: [
                jsx("time", { children: new Date(r.at).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }) }),
                jsx("b", { children: r.actor }), jsx("span", { children: [r.action, r.title ? " · " + r.title : "", r.detail ? " · " + r.detail : ""].join("") }),
                r.ok === false && jsx("span", { className: "pw-alert", children: "✗" }),
              ] }, i)) })),
            ] })] }),
          ] }),
          jsxs("div", { className: "pw-dialog-foot", children: [jsx(Button, { variant: "primary", onClick: onClose, children: t("closeSettings") })] }),
        ] }) })
    }
    const PROMPT_LOG_KEY = "dsh-passwords.login-prompt.v1", BROWSER_STATE_PREFIX = "dsh.sidebar-browser.v1."
    function loginPromptHost(value) {
      try { return new URL(String(value)).hostname.toLowerCase().replace(/^www\./, "") } catch { return "" }
    }
    function loginPromptOrigin(value) {
      try { return new URL(String(value)).origin } catch { return String(value ?? "") }
    }
    function sameLoginSite(a, b) {
      return Boolean(a && b) && (a === b || a.endsWith("." + b) || b.endsWith("." + a))
    }
    function isLoginTitle(value) { return /(?:登录|登入|登陆|sign\s*in|log\s*in|login|sign\s*on)/i.test(String(value ?? "")) }
    function isLoginTarget(target) {
      if (!target?.url) return false
      try {
        const u = new URL(target.url)
        if (/^(login|signin|sign-in|auth|accounts?|passport|sso|oauth)\./.test(u.hostname)) return true
        const hay = (u.pathname + u.search).toLowerCase()
        if (/(?:^|[\/_.-])(?:login|log-in|signin|sign-in|sign_in|signon|sign-on|sso|passport|oauth|authorize|auth)(?:[\/_.-]|$)/.test(hay)) return true
      } catch { return false }
      return isLoginTitle(target.title)
    }
    function readPromptLog() {
      try { const parsed = JSON.parse(localStorage.getItem(PROMPT_LOG_KEY) || "{}"); return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {} } catch { return {} }
    }
    function markPrompted(host) {
      try { localStorage.setItem(PROMPT_LOG_KEY, JSON.stringify({ ...readPromptLog(), [host]: Date.now() })) } catch { /* storage unavailable */ }
    }
    function readBrowserTargets(sessionId) {
      try {
        const state = JSON.parse(localStorage.getItem(BROWSER_STATE_PREFIX + sessionId) || "null")
        const targets = []
        for (const [tabId, tab] of Object.entries(state?.byTab ?? {})) {
          const target = tab?.entries?.[tab?.index]
          if (typeof target?.url === "string") targets.push({ tabId, url: target.url, title: String(target.title ?? "") })
        }
        return targets
      } catch { return [] }
    }
    async function vaultCoversSite(api, host) {
      try {
        const st = await api.status()
        if (!st?.exists || st.locked) return false
        for (const entry of (await api.list()) ?? []) {
          if (sameLoginSite(loginPromptHost("https://" + String(entry.title ?? "").trim()), host)) return true
          if (Array.isArray(entry.fields) && entry.fields.includes("url")) {
            try { const r = await api.reveal(entry.id, "url"); if (r?.ok && sameLoginSite(loginPromptHost(r.value), host)) return true } catch { /* ignore */ }
          }
        }
      } catch { /* treat as not covered */ }
      return false
    }
    async function probeLoginForm(target) {
      try {
        if (typeof document === "undefined") return null
        for (const node of document.querySelectorAll('webview[data-sidebar-browser-frame="webview"]')) {
          let url = ""
          try { url = typeof node.getURL === "function" ? node.getURL() : "" } catch { continue }
          if (!url || url.replace(/\/$/, "") !== String(target.url).replace(/\/$/, "")) continue
          if (typeof node.executeJavaScript !== "function") continue
          const result = await node.executeJavaScript(`(() => { const pw = document.querySelector('input[type="password"]'); if (!pw) return null; const f = pw.form || document; const u = f.querySelector('input[autocomplete="username"], input[type="email"], input[name*="user" i], input[name*="account" i], input[type="text"]'); return { username: u && typeof u.value === "string" ? u.value : "" } })()`, true)
          return result && typeof result === "object" ? result : null
        }
      } catch { /* best effort */ }
      return null
    }
    function LoginSavePrompt({ t, api, sidebarRight }) {
      const [candidate, setCandidate] = useState(null)
      const [form, setForm] = useState({ website: "", account: "", password: "" })
      const [showPassword, setShowPassword] = useState(false)
      const [remember, setRemember] = useState(true)
      const [busy, setBusy] = useState(false), [error, setError] = useState(""), [toast, setToast] = useState(null)
      const activeRef = useRef(null)
      const dismissedRef = useRef(new Set())
      function present(next) {
        if (activeRef.current !== null) return false
        activeRef.current = next.key ?? next.host
        setCandidate(next)
        setForm({ website: next.origin ?? loginPromptOrigin(next.site ?? ""), account: next.account ?? "", password: "" })
        setShowPassword(false); setRemember(true); setError("")
        return true
      }
      function close() {
        const cur = candidate
        activeRef.current = null
        setError("")
        if (cur?.requestId && typeof api.loginPromptCancel === "function") {
          dismissedRef.current.add(cur.requestId)
          Promise.resolve(api.loginPromptCancel(cur.requestId)).catch(() => {}).finally(() => setCandidate(null))
          return
        }
        setCandidate(null)
      }
      useEffect(() => {
        if (!sidebarRight?.mounted?.getSnapshot) return undefined
        let dead = false
        const inFlight = new Set()
        const scan = async () => {
          if (dead || activeRef.current !== null) return
          const sessionId = sidebarRight.mounted.getSnapshot()
          if (!sessionId) return
          for (const target of readBrowserTargets(sessionId)) {
            if (dead) return
            const host = loginPromptHost(target.url)
            if (!host || readPromptLog()[host] || inFlight.has(host)) continue
            inFlight.add(host)
            try {
              let username = "", matched = isLoginTarget(target)
              if (!matched) { const probe = await probeLoginForm(target); if (probe) { matched = true; username = String(probe.username ?? "") } }
              if (!matched) continue
              const covered = await vaultCoversSite(api, host)
              if (dead) return
              if (covered) { markPrompted(host); continue }
              if (present({ key: "auto:" + host, host, origin: loginPromptOrigin(target.url), account: username })) markPrompted(host)
              return
            } finally { inFlight.delete(host) }
          }
        }
        void scan()
        const timer = setInterval(() => { void scan() }, 1000)
        const unsubscribe = sidebarRight.mounted.subscribe(() => { void scan() })
        return () => { dead = true; clearInterval(timer); unsubscribe?.() }
      }, [api, sidebarRight])
      useEffect(() => {
        if (candidate || typeof api.loginPromptPending !== "function") return undefined
        let dead = false
        const poll = async () => {
          try {
            const pending = await api.loginPromptPending()
            if (dead || !Array.isArray(pending) || !pending.length) return
            const req = pending.find(item => item?.id && !dismissedRef.current.has(item.id))
            if (!req?.id) return
            present({ key: "tool:" + req.id, requestId: req.id, site: req.site, host: loginPromptHost(req.site) || String(req.site ?? ""), origin: loginPromptOrigin(req.site), account: String(req.account ?? "") })
          } catch { /* host unavailable; next tick retries */ }
        }
        void poll()
        const timer = setInterval(() => { void poll() }, 800)
        return () => { dead = true; clearInterval(timer) }
      }, [api, candidate])
      useEffect(() => { if (!toast) return undefined; const id = setTimeout(() => setToast(null), 2600); return () => clearTimeout(id) }, [toast])
      async function submit(event) {
        event?.preventDefault?.()
        if (busy || !candidate) return
        const account = form.account.trim(), password = form.password
        if (candidate.requestId) {
          if (!password) { setError(t("loginNeedPassword")); return }
          setError(""); setBusy(true)
          try {
            const website = form.website.trim() || candidate.origin
            if (remember) await api.add(loginPromptHost(website) || candidate.host, "login", "normal", "", "", [], { url: website, username: account, password }, "")
            await api.loginPromptAnswer(candidate.requestId, account, password, remember)
            activeRef.current = null; setCandidate(null); setError(""); setToast(t("loginSaved"))
          } catch (e) { setError(String(e?.message ?? e)) } finally { setBusy(false) }
          return
        }
        if (!remember) { close(); return }
        if (!password) { setError(t("loginNeedPassword")); return }
        setError(""); setBusy(true)
        try {
          const website = form.website.trim() || candidate.origin
          await api.add(loginPromptHost(website) || candidate.host, "login", "normal", "", "", [], { url: website, username: account, password }, "")
          setToast(t("loginSaved")); close()
        } catch (e) { setError(String(e?.message ?? e)) } finally { setBusy(false) }
      }
      if (!candidate) return toast ? jsx("div", { className: "pw-toast", role: "status", children: toast }) : null
      return h("div", { className: "pw-login-layer", role: "presentation", onMouseDown: e => { if (e.target === e.currentTarget) close() } },
        h("div", { className: "pw-login-card", role: "dialog", "aria-modal": "true", "aria-label": t("loginTitle"), onKeyDown: e => { if (e.key === "Escape") close() } },
          h("button", { type: "button", className: "pw-login-x", onClick: close, "aria-label": t("loginClose"), title: t("loginClose"), children: "×" }),
          h("div", { className: "pw-login-hero" },
            h("span", { className: "pw-login-badge" }, jsx(LockMark, { size: 30 })),
            h("h2", { children: t("loginTitle") }), h("p", { children: t("loginSubtitle") })),
          h("form", { className: "pw-login-form", onSubmit: submit },
            h("div", { className: "pw-login-sheet" },
              h("label", { className: "pw-login-row" }, h("span", { children: t("loginSite") }),
                h(Input, { type: "url", value: form.website, placeholder: "https://", autoComplete: "url", onChange: e => setForm(f => ({ ...f, website: e.target.value })) })),
              h("label", { className: "pw-login-row" }, h("span", { children: t("account") }),
                h(Input, { value: form.account, placeholder: t("accountPh"), autoComplete: "username", autoFocus: true, onChange: e => setForm(f => ({ ...f, account: e.target.value })) })),
              h("label", { className: "pw-login-row" }, h("span", { children: t("password") }),
                h("span", { className: "pw-secret-wrap" },
                  h(Input, { type: showPassword ? "text" : "password", value: form.password, placeholder: t("passwordPh"), autoComplete: "current-password", onChange: e => setForm(f => ({ ...f, password: e.target.value })) }),
                  h("button", { type: "button", className: "pw-eye", onClick: () => setShowPassword(v => !v), "aria-label": showPassword ? t("hide") : t("reveal"), title: showPassword ? t("hide") : t("reveal"), children: jsx(EyeIcon, { open: showPassword }) })))),
            h("label", { className: "pw-login-check" }, h("input", { type: "checkbox", checked: remember, onChange: e => setRemember(e.target.checked) }), t("loginRemember")),
            error && h("div", { className: "pw-alert", role: "alert", children: error }),
            h("div", { className: "pw-login-actions" },
              h(Button, { variant: "secondary", className: "pw-login-btn", disabled: busy, onClick: close, children: t("cancel") }),
              h(Button, { variant: "primary", className: "pw-login-btn", type: "submit", loading: busy, children: t("loginSubmit") })))))
    }
    function PasswordsApp({ t, api }) {
      const [snapshot, setSnapshot] = useState(null), [entries, setEntries] = useState([]), [query, setQuery] = useState(""), [editor, setEditor] = useState(undefined), [settingsOpen, setSettingsOpen] = useState(false), [busyId, setBusyId] = useState(null), [toast, setToast] = useState(null), [loadError, setLoadError] = useState("")
      const policy = snapshot?.policy ?? { accessMode: "readonly", modelReveal: "ask", revealRequiresConfirm: true }
      const refresh = useCallback(async () => {
        try {
          const st = await api.status(); let list = []
          if (st.exists && !st.locked) {
            const [items, pol] = await Promise.all([api.list(), api.getPolicy()])
            list = items; st.policy = pol
          }
          setEntries(list); setSnapshot(st); setLoadError("")
        } catch (e) { setLoadError(String(e?.message ?? e)) }
      }, [api])
      useEffect(() => { refresh(); const id = setInterval(refresh, 30000); return () => clearInterval(id) }, [refresh])
      useEffect(() => { if (!toast) return undefined; const id = setTimeout(() => setToast(null), 2600); return () => clearTimeout(id) }, [toast])
      async function remove(entry) {
        if (busyId || !window.confirm(t("deleteConfirm").replace("{title}", entry.title))) return
        setBusyId(entry.id)
        try { await api.remove(entry.id); await refresh(); setToast(t("deleted").replace("{title}", entry.title)) }
        catch (e) { setToast(String(e?.message ?? e)) } finally { setBusyId(null) }
      }
      const filtered = useMemo(() => {
        const q = query.toLowerCase().trim()
        if (!q) return entries
        return entries.filter(e => [e.title, kindLabel(t, e.kind), ...(e.tags ?? []), e.env ?? "", ...(e.fields ?? [])].join(" ").toLowerCase().includes(q))
      }, [entries, query, t])
      const injected = new Set(snapshot?.envVariables ?? [])
      const header = jsxs("header", { className: "pw-head", children: [
        jsxs("div", { className: "pw-heading", children: [jsx("span", { className: "pw-heading-icon", children: jsx(LockMark, { size: 24 }) }), jsx("h2", { children: t("nav") }), snapshot?.exists && jsx("span", { className: "pw-count", children: replaceN(t("count"), entries.length) })] }),
        jsxs("div", { className: "pw-actions", children: [
          jsx(Button, { variant: "primary", onClick: () => setEditor({ mode: "new" }), disabled: !snapshot?.exists, children: "+ " + t("add") }),
          jsx(Button, { variant: "ghost", onClick: () => setSettingsOpen(true), disabled: !snapshot?.exists, children: t("settings") }),
        ] }),
      ] })
      if (!snapshot && !loadError) return jsxs("div", { className: "pw-shell", children: [header, jsx("div", { className: "pw-status", role: "status", children: jsx("p", { className: "pw-note", children: t("loading") }) })] })
      if (loadError) return jsxs("div", { className: "pw-shell", children: [header, jsxs("div", { className: "pw-status is-danger", role: "alert", children: [
        jsx("span", { className: "pw-status-icon", children: jsx(LockMark, { size: 22 }) }), jsxs("div", { children: [jsx("h3", { children: t("unavailableTitle") }), jsx("p", { children: loadError })] }),
        jsx(Button, { small: true, variant: "secondary", onClick: refresh, children: t("retry") }),
      ] })] })
      if (snapshot.corrupted || snapshot.operationError || !snapshot.exists || snapshot.legacyPending) return jsxs("div", { className: "pw-shell", children: [header, jsxs("div", { className: "pw-status is-danger", role: "alert", children: [
        jsx("span", { className: "pw-status-icon", children: jsx(LockMark, { size: 22 }) }),
        jsxs("div", { children: [jsx("h3", { children: snapshot.legacyPending ? t("legacyTitle") : snapshot.corrupted ? t("corruptTitle") : t("unavailableTitle") }), jsx("p", { children: snapshot.legacyPending ? t("legacyHint") : snapshot.loadError ?? snapshot.operationError ?? t("corruptHint") })] }),
      ] })] })
      return jsxs("div", { className: "pw-shell", children: [
        header,
        jsx("div", { className: "pw-toolbar", children: jsxs("div", { className: "pw-search", children: [
          jsx("svg", { className: "pw-search-icon", viewBox: "0 0 16 16", fill: "none", "aria-hidden": "true", children: jsx("path", { d: "m11.2 11.2 3 3M7 12A5 5 0 1 0 7 2a5 5 0 0 0 0 10Z", stroke: "currentColor", strokeWidth: "1.5", strokeLinecap: "round" }) }),
          jsx(Input, { type: "search", value: query, placeholder: t("searchPh"), "aria-label": t("searchPh"), onChange: e => setQuery(e.target.value) }),
        ] }) }),
        entries.length === 0 ? jsxs("div", { className: "pw-empty", children: [
          jsx("span", { className: "pw-empty-icon", children: jsx(LockMark, { size: 30 }) }), jsx("h3", { children: t("emptyTitle") }), jsx("p", { children: t("emptyHint") }),
          jsx(Button, { variant: "primary", onClick: () => setEditor({ mode: "new" }), children: t("emptyAction") }),
        ] }) : filtered.length === 0 ? jsxs("div", { className: "pw-empty", children: [jsx("h3", { children: t("noMatches") }), jsx("button", { type: "button", className: "pw-link", onClick: () => setQuery(""), children: t("clearSearch") })] })
          : jsx("div", { className: "pw-list", children: filtered.map(entry => jsx(EntryCard, {
            t, api, entry, busy: busyId === entry.id, injectionActive: injected.has(entry.env), requireConfirm: policy.revealRequiresConfirm !== false,
            onEdit: e => setEditor({ mode: "edit", entry: e }), onDelete: remove,
          }, `${entry.id}:${entry.updatedAt ?? 0}:${policy.revealRequiresConfirm !== false ? 1 : 0}`)) }),
        editor && jsx(EntryEditor, { t, api, entry: editor.mode === "edit" ? editor.entry : undefined, onClose: () => setEditor(undefined), onSaved: async () => { await refresh(); setEditor(undefined); setToast(t("saved")) } }),
        settingsOpen && jsx(SettingsModal, { t, api, policy, onClose: () => setSettingsOpen(false), onPolicy: next => { setSnapshot(s => ({ ...s, policy: next })); refresh() }, onToast: setToast }),
        toast && jsx("div", { className: "pw-toast", role: "status", children: toast }),
      ] })
    }
    const inject = ["slots", "locale", "connection"]
    function apply(ctx) {
      console.log("passwords: client plugin loaded")
      ctx.effect(() => injectStyles(), "dsh-passwords: styles")
      ctx.effect(() => {
        const reg = ctx.locale.register(NS, { zh, en })
        return () => {
          if (clipboardClearTimer !== null) clearTimeout(clipboardClearTimer)
          clipboardClearTimer = null
          const pending = clipboardPendingValue; clipboardPendingValue = null
          if (pending !== null) try { navigator.clipboard.readText().then(cur => { if (cur === pending) navigator.clipboard.writeText("").catch(() => {}) }).catch(() => {}) } catch { /* unavailable */ }
          reg?.()
        }
      }, "dsh-passwords: dictionaries")
      const t = ctx.locale.bind(NS), connection = ctx.get("connection")
      async function call(method, args = {}) {
        const result = await connection.rpc.call("/api", `passwords/${method}`, { args })
        if (!result.ok) throw new Error(String(result.error?.message ?? result.error ?? `${method} failed`))
        return result.value
      }
      const expectOk = result => {
        if (result && typeof result === "object" && result.ok === false) throw new Error(String(result.error ?? "operation failed"))
        return result
      }
      const api = {
        status: () => call("status", {}), list: () => call("list", {}), reveal: (id, field) => call("reveal", { id, field }),
        add: (title, kind, sensitivity, env, envField, tags, fields, notes) => call("add", { title, kind, sensitivity, env, envField, tags, fields, notes }).then(expectOk),
        update: (id, patch) => call("update", { id, patch }).then(expectOk), remove: id => call("remove", { id }).then(expectOk),
        getPolicy: () => call("getPolicy", {}), setPolicy: (accessMode, autoCapture, totpViaModel, envExport, modelReveal, revealRequiresConfirm) => call("setPolicy", { accessMode, autoCapture, totpViaModel, envExport, modelReveal, revealRequiresConfirm }),
        recentAudit: limit => call("recentAudit", { limit }), verifyAudit: () => call("verifyAudit", {}), verifyVault: () => call("verifyVault", {}),
        loginPromptPending: () => call("loginPromptPending", {}),
        loginPromptAnswer: (requestId, account, password, saved) => call("loginPromptAnswer", { requestId, account, password, saved }).then(expectOk),
        loginPromptCancel: requestId => call("loginPromptCancel", { requestId }).then(expectOk),
      }
      const Root = () => jsx(PasswordsApp, { t, api })
      ctx.slots.inject("settings.section", () => ctx.slots.register({ name: "settings.section", id: "passwords", order: 31, label: () => t("nav"), locale: NS, inject: () => ({}) }, Root))
      const sidebarRight = typeof ctx.get === "function" ? ctx.get("sidebarRight") : undefined
      const PromptRoot = () => jsx(LoginSavePrompt, { t, api, sidebarRight })
      ctx.slots.inject("shell.overlay", () => ctx.slots.register({ name: "shell.overlay", id: "passwords.login-prompt", order: 80, label: () => t("loginTitle"), locale: NS }, PromptRoot))
    }
    Object.assign(exports, { NS, apply, inject, PasswordsApp, EntryEditor, SettingsModal, LoginSavePrompt, buildEntryFields, primarySecretField, injectStyles, loginPromptHost, isLoginTarget, readBrowserTargets, vaultCoversSite, readPromptLog, markPrompted, PROMPT_LOG_KEY, BROWSER_STATE_PREFIX })
    return module.exports
  },
})
