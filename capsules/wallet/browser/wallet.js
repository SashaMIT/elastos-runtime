import {readWalletInventory} from "/apps/home/wallet-signin-methods.mjs?v=wallet-signin-2";
import { createWalletActivity } from "./wallet-activity.js?v=wallet-20261115a";
import {
  createWalletApi,
  readHomeOrigin,
  readLaunchToken,
  readQueryParam,
} from "./wallet-api.js?v=wallet-20260715a";
import { createWalletAccountActions } from "./wallet-account-actions.js?v=wallet-restore-2";
import {
  BALANCE_NETWORKS,
  MANAGED_CHAIN_NAMESPACES,
  METHOD_LABELS,
  METHOD_MONOGRAMS,
  accountDisplayBalance,
  accountName,
  accountDisplayName,
  walletDisplay,
  cardAddressDisplay,
  cardNetworkLabel,
  chainLabel,
  delta24h,
  formatAmount,
  formatMoney,
  isEvmChainNamespace,
  isPasskeyManagedAccount,
  methodForAccount,
  nextAccountName,
  readText,
  shortAddress,
  validateAddress,
} from "./wallet-format.js?v=wallet-20260819f";
import { createWalletFlows } from "./wallet-flows.js?v=wallet-restore-2";
import { createWalletCreateAccountFlow } from "./wallet-create-account-flow.js?v=wallet-20260711b";
import { createWalletReceiveFlow } from "./wallet-receive-flow.js?v=wallet-20260523a";
import { createWalletRequests } from "./wallet-requests.js?v=wallet-20261115b";
import { createWalletSendFlow } from "./wallet-send-flow.js?v=wallet-20260711b";
import { createWalletStateLoader } from "./wallet-state.js?v=wallet-20260819f";
import { createWalletPreferences } from "./wallet-preferences.js?v=wallet-restore-2";
import {
  accountCard,
  copyButton,
  copyIconButton,
  createWalletRender,
  emptyHero,
  setBusy,
  textNode,
} from "./wallet-render.js?v=wallet-20260819f";
import {
  createHomeClipboardClient,
} from "/apps/home/home-clipboard-client.js?v=home-20261111a";

const statusNode = document.querySelector("#wallet-status");
const homeParentOrigin = readHomeOrigin();
const accountsNode = document.querySelector("#wallet-accounts");
const requestsNode = document.querySelector("#wallet-hero-pending");
const stateNode = document.querySelector("#wallet-account-state");
const accountActionsNode = document.querySelector(".wallet-section-actions");
const balanceStateNode = document.querySelector("#wallet-balance-state");
const totalBalanceNode = document.querySelector("#wallet-total-balance");
const deltaNode = document.querySelector("#wallet-delta");
const deltaValueNode = document.querySelector("#wallet-delta-value");
const sendButton = document.querySelector("#wallet-send");
const receiveButton = document.querySelector("#wallet-receive");
const getStartedNode = document.querySelector("#wallet-get-started");
const connectCtaButton = document.querySelector("#wallet-connect-cta");
const signersSection = document.querySelector("#wallet-signers");
const accountCardNode = document.querySelector("#wallet-account-card");
const accountCardAddressNode = document.querySelector("#wallet-account-card-address");
const accountCardCopyNode = document.querySelector("#wallet-account-card-copy");
const accountCardNameNode = document.querySelector("#wallet-account-card-name");
const accountCardNetworkNode = document.querySelector("#wallet-account-card-network");
const heroSceneNode = document.querySelector(".wallet-hero-scene");
const heroNode = document.querySelector(".wallet-hero");
const heroBackNode = document.querySelector("#wallet-hero-back");
const accountsSectionNode = document.querySelector(".wallet-accounts-section");
const accountsBackNode = document.querySelector("#wallet-accounts-back");
const modalBackdropNode = document.querySelector("#wallet-modal-backdrop");
const modalNode = document.querySelector("#wallet-modal");
const activityNode = document.querySelector("#wallet-activity");

let activeHomeToken = readLaunchToken();
const homeClipboard = createHomeClipboardClient({
  targetId: "wallet",
  homeOrigin: homeParentOrigin,
  homeToken: activeHomeToken,
});
homeClipboard.start();
let currentAccounts = [];
let currentInventory = { principal_id: "", entries: [], apps_available: false, unavailable: false };
let walletAccountLoadGeneration = 0;
let walletEntryToOpen = readQueryParam("wallet_entry");
let currentDefaults = [];
let currentBalanceRows = [];
let currentPrices = {};
let currentApprovalMethods = {};
// Home preloads the Wallet rail out of sight. Ask for market prices only
// after the person opens it, as in the window presentation.
let walletShownToUser = readQueryParam("preload") !== "1";
let pricesStale = false;
let pricesUnavailable = false;
let currentRequests = [];
let selectedAccountId = "";
let reviewWalletRequestId = readQueryParam("wallet_request");
let refreshWalletStateInFlight = null;
let walletRefreshQueued = false;
let walletStateRevision = 0;
let refreshWalletMarketInFlight = null;
let walletMarketRefreshQueued = false;
const { fetchJson, notifyHomeSummaryChanged, requestPasskeyStepUp, shellHeaders } = createWalletApi({
  getHomeToken: () => activeHomeToken,
});
const { showStatus } = createWalletRender({ statusNode });
const {
  closeModal,
  flowRow,
  flowStaticRow,
  modalButton,
  openFlowModal,
  openInfoModal,
} = createWalletFlows({
  modalNode,
  modalBackdropNode,
  heroNode,
  heroBackNode,
  accountsSectionNode,
  accountsBackNode,
  showStatus,
});
const { renderActivity } = createWalletActivity({ activityNode, textNode });
const { loadBalanceRows, loadPrices } = createWalletStateLoader({ fetchJson, shellHeaders });
const {
  applyCurrencySelection,
  applyPrivacyState,
  bindPreferenceEvents,
  closeDrawers,
  getDisplayCurrency,
  getPrivacyMode,
  openApprovalMethod,
  openDrawer,
  renderMethods,
  togglePrivacy,
} = createWalletPreferences({
  closeModal,
  fetchJson,
  getHomeToken: () => activeHomeToken,
  modalButton,
  notifyHomeSummaryChanged,
  openFlowModal,
  renderAll,
  requestPasskeyStepUp,
  refreshWalletState,
  shellHeaders,
  showStatus,
});
const {
  onRequestClick,
  openPendingReview,
  pendingWalletRequests,
  requestsWithDecisions,
  renderRequests,
} = createWalletRequests({
  clearRequestSelection: () => {
    reviewWalletRequestId = "";
    currentRequests = requestsWithDecisions(currentRequests);
    renderActivity(currentRequests);
    renderApprovalsBadge(pendingWalletRequests(currentRequests).length);
  },
  fetchJson,
  notifyHomeSummaryChanged,
  openApprovalMethod,
  requestPasskeyStepUp,
  refreshWalletState,
  requestsNode,
  shellHeaders,
  showStatus,
});
const {
  loadAccountQr,
  openReceiveFlow,
  qrForAccount,
  renderReceiveAddress,
} = createWalletReceiveFlow({
  buildViewAccounts,
  closeModal,
  copyButton,
  fetchJson,
  flowRow,
  modalButton,
  onQrReady: () => {},
  openFlowModal,
  openInfoModal,
  selectedOrDefaultAccount,
  shellHeaders,
  textNode,
});
const { onCreateManagedWallet, openCreateAccountFlow, openImportRecoveryKeyFlow } = createWalletCreateAccountFlow({
  MANAGED_CHAIN_NAMESPACES,
  buildViewAccounts,
  closeModal,
  fetchJson,
  flowRow,
  modalButton,
  modalNode,
  nextAccountName,
  notifyHomeSummaryChanged,
  openFlowModal,
  readText,
  refreshWalletState,
  requestPasskeyStepUp,
  setBusy,
  shellHeaders,
  showStatus,
});
const { canSendFromAccount, openSendFlow } = createWalletSendFlow({
  METHOD_LABELS,
  accountDisplayBalance,
  buildViewAccounts,
  closeModal,
  fetchJson,
  flowRow,
  flowStaticRow,
  formatAmount,
  getCurrentPrices: () => currentPrices,
  getCurrentRequests: () => requestsWithDecisions(currentRequests),
  getDisplayCurrency,
  isPasskeyManagedAccount,
  modalButton,
  notifyHomeSummaryChanged,
  openFlowModal,
  readText,
  refreshWalletState,
  renderActivity,
  requestPasskeyStepUp,
  selectedOrDefaultAccount,
  setBusy,
  setCurrentRequests: (requests) => {
    currentRequests = requests;
  },
  shellHeaders,
  shortAddress,
  showStatus,
  textNode,
  validateAddress,
});
const { onAccountClick, onDocumentClick } = createWalletAccountActions({
  buildViewAccounts,
  clearAccountSelection,
  closeModal,
  copyText,
  fetchJson,
  flowRow,
  flowStaticRow,
  getSelectedAccountId: () => selectedAccountId,
  modalButton,
  modalNode,
  notifyHomeSummaryChanged,
  openAccountDetail,
  openApprovalMethod,
  openFlowModal,
  openInfoModal,
  refreshWalletState,
  renderReceiveAddress,
  requestPasskeyStepUp,
  shellHeaders,
  showStatus,
});

boot();

function boot() {
  configureWalletWindowSelection();
  applyCurrencySelection();
  applyPrivacyState();
  accountsNode?.addEventListener("click", onAccountClick);
  requestsNode?.addEventListener("click", onRequestClick);
  document.addEventListener("click", onWalletActionClick);
  sendButton?.addEventListener("click", openSendFlow);
  receiveButton?.addEventListener("click", openReceiveFlow);
  connectCtaButton?.addEventListener("click", focusSignersSection);
  document.querySelector("#wallet-create-cta")?.addEventListener("click", openCreateAccountFlow);
  modalBackdropNode?.addEventListener("click", closeModal);
  document.addEventListener("click", onDocumentClick);
  document.addEventListener("keydown", (event) => {
    if (event.key !== "Escape") {
      return;
    }
    const settingsDrawer = document.querySelector("#wallet-settings-drawer");
    const activityDrawer = document.querySelector("#wallet-activity-drawer");
    const hadOverlay = Boolean(
      (modalNode && !modalNode.hidden)
        || (settingsDrawer && !settingsDrawer.hidden)
        || (activityDrawer && !activityDrawer.hidden)
        || heroNode?.classList.contains("is-flipped")
        || accountsSectionNode?.classList.contains("is-flipped"),
    );
    closeModal();
    closeDrawers();
    if (!hadOverlay) {
      clearAccountSelection();
    }
  });
  bindPreferenceEvents();
  document.querySelector("#wallet-activity-open")?.addEventListener("click", openActivityChrome);
  applyRailPresentationChrome();
  window.addEventListener("message", onRuntimeEvents);
  window.addEventListener("message", onWalletRefreshMessage);
  window.addEventListener("message", onShellMenuCommand);
  window.addEventListener("message", onWalletChromeCommand);
  window.addEventListener("message", onHomeConnectCommand);
  window.addEventListener("pagehide", () => {
    if (activeHomeToken && homeParentOrigin && window.top !== window) {
      window.top.postMessage({type:"home:app-retired", homeToken:activeHomeToken}, homeParentOrigin);
    }
  }, {once:true});
  refreshWalletState().catch((error) => showStatus(String(error.message || error), "error"));
}

function walletSelectionBlocked() {
  return Boolean((modalNode && !modalNode.hidden)
    || document.querySelector("#wallet-settings-drawer:not([hidden]), #wallet-activity-drawer:not([hidden]), .wallet-request button:disabled")
    || heroNode?.classList.contains("is-flipped") || accountsSectionNode?.classList.contains("is-flipped"));
}

function configureWalletWindowSelection() {
  if (!activeHomeToken || readQueryParam("presentation") === "rail" || window.parent === window.top) return;
  const homeToken = activeHomeToken;
  const documentNonce = window.crypto.randomUUID();
  let active = true;
  let busy = false;
  let lastSequence = 0;
  const exact = (value, keys) => Boolean(value && typeof value === "object" && !Array.isArray(value)
    && Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key)));
  window.addEventListener("pagehide", () => {
    active = false;
    window.parent.postMessage({ type: "home:app-unloading", homeToken, documentNonce }, "*");
  }, { once: true });
  window.addEventListener("message", async (event) => {
    const data = event.data;
    if (!active || event.source !== window.parent || event.origin !== "null"
      || homeToken !== activeHomeToken || !data || data.homeToken !== homeToken
      || typeof data.requestId !== "string" || !/^[a-zA-Z0-9-]{1,64}$/.test(data.requestId)) return;
    if (data.type === "elastos.wallet.window-ready.request/v1"
      && exact(data, ["type", "homeToken", "requestId"])) {
      window.parent.postMessage({ type: "elastos.wallet.window-ready.result/v1",
        homeToken, documentNonce, requestId: data.requestId }, "*");
      return;
    }
    if (data.type !== "elastos:wallet-chrome-command" || !["review-request", "open-entry"].includes(data.cmd)
      || !exact(data, ["type", "cmd", "homeToken", "requestId", "documentNonce", "sequence", "expiresAt", "query"])
      || data.documentNonce !== documentNonce || !Number.isSafeInteger(data.sequence)
      || data.sequence <= lastSequence || !Number.isSafeInteger(data.expiresAt)
      || data.expiresAt <= Date.now() || data.expiresAt > Date.now() + 15000) return;
    lastSequence = data.sequence;
    const current = () => active && homeToken === activeHomeToken && Date.now() < data.expiresAt;
    let ok = false;
    let failureCopy = "Finish the current review or edit, then open this request again.";
    if (data.cmd === 'open-entry' && !busy && !walletSelectionBlocked()
      && exact(data.query, ['wallet_entry']) && typeof data.query.wallet_entry === 'string'
      && /^[a-zA-Z0-9:._-]{1,256}$/.test(data.query.wallet_entry)) {
      busy = true;
      try {
        ok = await openWalletEntry(data.query.wallet_entry, current);
      } catch (_) {failureCopy = 'Could not open this wallet. Refresh Wallet and try again.';}
      finally {busy = false;}
    }
    if (data.cmd === "review-request" && !busy && !walletSelectionBlocked() && exact(data.query, ["wallet_request"])
      && typeof data.query.wallet_request === "string" && /^[a-zA-Z0-9:._-]{1,256}$/.test(data.query.wallet_request)) {
      busy = true;
      try {
        // Read without repainting: the person can start a review while this waits.
        const summary = await fetchJson("/api/apps/wallet/wallet/summary", { headers: shellHeaders() });
        if (current() && !walletSelectionBlocked()) {
          currentRequests = Array.isArray(summary?.wallet_approvals?.approval_requests)
            ? summary.wallet_approvals.approval_requests : [];
          reviewWalletRequestId = data.query.wallet_request;
          renderWalletReviewRequests();
          ok = true;
        }
      } catch (_error) {
        failureCopy = "Could not open this request. Refresh Wallet and try again.";
      } finally { busy = false; }
    }
    if (current() && !ok) showStatus(failureCopy, "muted");
    if (active) window.parent.postMessage({ type: "elastos.wallet.window.result/v1",
      homeToken, documentNonce, requestId: data.requestId, ok }, "*");
  });
  window.parent.postMessage({ type: "home:app-ready", homeToken, documentNonce }, "*");
}

function applyRailPresentationChrome() {
  const presentation = readQueryParam("presentation") === "rail" ? "rail" : "window";
  document.documentElement.dataset.walletPresentation = presentation;
  if (presentation === "rail") {
    document.querySelector(".wallet-hero-nav")?.setAttribute("hidden", "");
  }
}

function openActivityChrome() {
  const pending = pendingWalletRequests(currentRequests);
  if (pending.length > 0) {
    closeDrawers();
    openPendingReview();
    return;
  }
  openDrawer("activity");
}

function onShellMenuCommand(event) {
  if (event.origin !== "null" || event.source !== window.parent) {
    return;
  }
  const message = event.data;
  if (message?.type !== "elastos:menu-command" || typeof message.cmd !== "string") {
    return;
  }
  switch (message.cmd) {
    case "send":
      openSendFlow();
      return;
    case "receive":
      openReceiveFlow();
      return;
    case "refresh":
      refreshWalletState().catch((error) => showStatus(String(error.message || error), "error"));
      return;
    case "create-account":
      openCreateAccountFlow();
      return;
    case "import-recovery-key":
      openImportRecoveryKeyFlow();
      return;
    default:
  }
}


function onHomeConnectCommand(event) {
  if (event.source !== window.top || event.origin !== homeParentOrigin) return;
  const message = event.data;
  if (message?.type === "elastos.wallet.connect-entry/v1" && Object.keys(message).length === 1) {
    void refreshWalletState().then(focusSignersSection, error => showStatus(error.message, "error"));
    return;
  }
  if (message?.type !== "elastos.wallet.connect/v1"
    || Object.keys(message).length !== 2
    || !["wallet-metamask", "wallet-unisat", "wallet-walletconnect"].includes(message.target)) return;
  openApprovalMethod(message.target);
}

function onWalletChromeCommand(event) {
  if (event.origin !== "null" || event.source !== window.parent) {
    return;
  }
  const message = event.data;
  if (message?.type !== "elastos:wallet-chrome-command" || typeof message.cmd !== "string") {
    return;
  }
  switch (message.cmd) {
    case "open-activity":
    case "open-approvals":
      openActivityChrome();
      return;
    case "open-settings":
      openDrawer("settings");
      return;
    case "toggle-privacy":
      togglePrivacy();
      return;
    case "close-overlays":
      closeModal();
      closeDrawers();
      return;
    default:
  }
}

function onWalletRefreshMessage(event) {
  if (event.origin !== "null" || event.source !== window.parent) {
    return;
  }
  const message = event.data || {};
  if (message.type !== "elastos:wallet-refresh") {
    return;
  }
  // Home sends this refresh when the user opens the Wallet rail.
  walletShownToUser = true;
  refreshWalletState().catch((error) =>
    showStatus(String(error.message || error), "error"),
  );
}

function onRuntimeEvents(event) {
  if (event.origin !== homeParentOrigin || event.source !== window.top) {
    return;
  }
  const message = event.data || {};
  if (message.type === 'home:wallet-signin-changed' && Object.keys(message).length === 1) {
    refreshWalletState().catch(error=>showStatus(String(error.message || error),'error')); return;
  }
  if (message.type !== "elastos:runtime-events" || !Array.isArray(message.events)) {
    return;
  }
  if (message.events.some(walletRuntimeEventIsRelevant)) {
    refreshWalletState().catch((error) =>
      showStatus(String(error.message || error), "error"),
    );
  }
}

function walletRuntimeEventIsRelevant(event) {
  const kind = String(event && event.kind || "");
  const scope = String(event && event.scope || "");
  return (
    scope === "wallet" ||
    kind.startsWith("wallet.") ||
    kind === "account.balance.changed"
  );
}

function onWalletActionClick(event) {
  const create = event.target && event.target.closest("[data-wallet-create-account]");
  if (create) {
    onCreateManagedWallet(event);
    return;
  }
  const importKey = event.target && event.target.closest("[data-wallet-import-recovery-key]");
  if (importKey) {
    openImportRecoveryKeyFlow();
  }
}

async function refreshWalletState() {
  if (refreshWalletStateInFlight) {
    walletRefreshQueued = true;
    return refreshWalletStateInFlight.finally(refreshWalletMarketState);
  }
  refreshWalletStateInFlight = (async () => {
    try {
      do {
        walletRefreshQueued = false;
        await loadWalletState();
      } while (walletRefreshQueued);
    } finally {
      refreshWalletStateInFlight = null;
    }
  })();
  // Market reads serve the committed list even when its requests are unavailable
  // or a later account fetch fails. Preserve the account error for the caller.
  return refreshWalletStateInFlight.finally(refreshWalletMarketState);
}

function emptyInventory(unavailable = false) {
  return { principal_id: "", entries: [], apps_available: false, unavailable };
}

async function loadWalletState() {
  if (!activeHomeToken) {
    walletAccountLoadGeneration += 1;
    walletStateRevision += 1;
    currentAccounts = [];
    currentInventory = emptyInventory();
    currentDefaults = [];
    currentBalanceRows = [];
    currentPrices = {};
    currentRequests = [];
    renderAll();
    showStatus("Open Wallet from Home.", "error");
    return;
  }
  const token = activeHomeToken;
  const generation = ++walletAccountLoadGeneration;
  const [summary, inventoryResult] = await Promise.all([
    fetchJson("/api/apps/wallet/wallet/summary", { headers: shellHeaders() }),
    readWalletInventory(token).then(
      (inventory) => ({ ok: true, inventory }),
      () => ({ ok: false }),
    ),
  ]);
  if (generation !== walletAccountLoadGeneration || token !== activeHomeToken) return;
  const walletAccounts = summary && summary.wallet_accounts;
  const walletApprovals = summary && summary.wallet_approvals;
  const requestsUnavailable = walletApprovals?.available === false;
  currentApprovalMethods = summary && summary.approval_methods
    ? summary.approval_methods
    : {};
  currentAccounts = Array.isArray(walletAccounts && walletAccounts.accounts)
    ? walletAccounts.accounts
    : [];
  currentDefaults = Array.isArray(walletAccounts && walletAccounts.default_accounts)
    ? walletAccounts.default_accounts
    : [];
  if (inventoryResult.ok) {
    const inventory = inventoryResult.inventory;
    if (currentInventory.principal_id && inventory.principal_id
      && inventory.principal_id !== currentInventory.principal_id) {
      selectedAccountId = "";
    }
    currentInventory = {
      principal_id: inventory.principal_id,
      entries: Array.isArray(inventory.entries) ? inventory.entries : [],
      apps_available: inventory.apps_available !== false,
      unavailable: false,
    };
  } else {
    currentInventory = {
      principal_id: currentInventory.principal_id,
      entries: [],
      apps_available: false,
      unavailable: true,
    };
  }
  if (!requestsUnavailable) currentRequests = requestsWithDecisions(Array.isArray(walletApprovals && walletApprovals.approval_requests)
    ? walletApprovals.approval_requests : []);
  // Only a committed account read can supersede an in-flight market result.
  walletStateRevision += 1;
  // Saved addresses are ready before market reads.
  renderAll();
  if (walletEntryToOpen) {
    const entry = walletEntryToOpen;
    walletEntryToOpen = "";
    await openWalletEntry(entry);
  }
  if (requestsUnavailable) throw new Error("Wallet could not load your requests.");
}

async function refreshWalletMarketState() {
  if (!activeHomeToken) return;
  if (refreshWalletMarketInFlight) {
    walletMarketRefreshQueued = true;
    return refreshWalletMarketInFlight;
  }
  refreshWalletMarketInFlight = (async () => {
    try {
      do {
        walletMarketRefreshQueued = false;
        const revision = walletStateRevision;
        const [prices, balances] = await Promise.all([
          loadPrices({ requestAccess: walletShownToUser }),
          loadBalanceRows(currentAccounts),
        ]);
        // A newer account read owns the view. Coalesce its market refresh too.
        if (revision !== walletStateRevision) continue;
        currentPrices = prices.prices || {};
        pricesStale = Boolean(prices.stale);
        pricesUnavailable = Boolean(prices.unavailable);
        currentBalanceRows = balances;
        renderAll();
      } while (walletMarketRefreshQueued);
    } finally {
      refreshWalletMarketInFlight = null;
    }
  })();
  return refreshWalletMarketInFlight;
}

function renderAll() {
  const scrollY = window.scrollY;
  currentRequests = requestsWithDecisions(currentRequests);
  const allAccounts = buildViewAccounts();
  const pending = pendingWalletRequests(currentRequests);
  renderHero(allAccounts);
  renderHeroAccount(allAccounts);
  renderAccounts(allAccounts);
  renderSettingsWallets(allAccounts);
  renderWalletReviewRequests();
  renderMethods(allAccounts, currentApprovalMethods, currentInventory);
  renderActivity(currentRequests);
  renderApprovalsBadge(pending.length);
  updateFlowButtons(allAccounts);
  if (window.scrollY !== scrollY) window.scrollTo(0, scrollY);
}

function renderWalletReviewRequests() {
  const pending = pendingWalletRequests(currentRequests);
  const reviewRequests = reviewWalletRequestId
    ? pending.filter((request) => readText(request.request_id) === reviewWalletRequestId)
    : pending;
  const focusedRequestVisible = renderRequests(reviewRequests, reviewWalletRequestId);
  if (reviewWalletRequestId && focusedRequestVisible) {
    showStatus("Review this request.", "muted");
  } else if (reviewWalletRequestId) {
    showStatus("This request is unavailable. Check Activity and any wallet you used, then go back to the app and start a new request.", "muted");
  }
}

function buildViewAccounts() {
  const groups = new Map();
  currentAccounts.forEach((account, index) => {
    const method = methodForAccount(account);
    const groupKey = accountGroupKey(account, method);
    if (!groups.has(groupKey)) {
      groups.set(groupKey, {
        key: groupKey,
        method,
        records: [],
        firstIndex: index,
      });
    }
    groups.get(groupKey).records.push(account);
  });
  return [...groups.values()].map((group) => viewAccountForGroup(group));
}

function accountGroupKey(account, method) {
  const address = readText(account.address).toLowerCase();
  if (isEvmChainNamespace(account.chain_namespace)) {
    return `${method}:eip155:${address}`;
  }
  return `${method}:${account.chain_namespace}:${address || account.account_id}`;
}

function viewAccountForGroup(group) {
  const primary = primaryAccountRecord(group.records);
  const namespaces = namespacesForAccountGroup(group.records);
  const assets = namespaces
    .map((namespace) => assetForNamespace(group.records, namespace))
    .filter(Boolean);
  const usd = assets.reduce((sum, asset) => sum + asset.usd, 0);
  const amount = assets.reduce((sum, asset) => sum + asset.amount, 0);
  const symbol = assets[0]?.symbol || BALANCE_NETWORKS[primary.chain_namespace]?.symbol || "";
  const balanceAvailable = assets.some((asset) => asset.available);
  const priceAvailable = assets.some((asset) => asset.priceAvailable);
  return {
    ...primary,
    account_id: primary.account_id,
    account_ids: group.records.map((account) => account.account_id),
    account_records: group.records,
    chain_namespaces: namespaces,
    name: accountName(primary, group.firstIndex),
    network: accountNetworkLabel(group.records),
    method: group.method,
    monogram: METHOD_MONOGRAMS[group.method] || "?",
    balanceAvailable,
    priceAvailable,
    symbol,
    amount,
    usd,
    assets: assets.filter((asset) => asset.rawValue > 0n),
  };
}

function primaryAccountRecord(records) {
  const defaultIds = new Set(currentDefaults.map((item) => item.account_id));
  return records.find((account) => defaultIds.has(account.account_id)) || records[0];
}

function namespacesForAccountGroup(records) {
  if (records.some((account) => isEvmChainNamespace(account.chain_namespace))) {
    return Object.keys(BALANCE_NETWORKS).filter((namespace) => namespace.startsWith("eip155:"));
  }
  return [...new Set(records.map((account) => account.chain_namespace))];
}

function accountNetworkLabel(records) {
  if (records.some((account) => isEvmChainNamespace(account.chain_namespace))) {
    return "EVM";
  }
  return chainLabel(records[0]?.chain_namespace);
}

function assetForNamespace(records, namespace) {
  const account = records.find((item) => item.chain_namespace === namespace) || records[0];
  const key = balanceKey(namespace, account.address);
  const row = currentBalanceRows.find((item) => {
    if (item.balance_key) {
      return item.balance_key === key;
    }
    const rowAccount = item.account || {};
    return balanceKey(rowAccount.chain_namespace, rowAccount.address) === key;
  });
  const config = BALANCE_NETWORKS[namespace];
  const symbol = row?.symbol || config?.symbol || "";
  if (!symbol) {
    return null;
  }
  const amount = row?.available ? row.amount : 0;
  const usd = amount * (currentPrices[symbol]?.usd || 0);
  return {
    symbol,
    amount,
    usd,
    rawValue: row?.rawValue || 0n,
    available: Boolean(row?.available),
    priceAvailable: Boolean(currentPrices[symbol]),
    chain_namespace: namespace,
    account_id: account.account_id,
    network: chainLabel(namespace),
  };
}

function balanceKey(namespace, address) {
  return `${readText(namespace)}:${readText(address).toLowerCase()}`;
}

function renderHero(accounts) {
  const totalUsd = accounts.reduce((sum, account) => sum + account.usd, 0);
  const pricedAssets = accounts.filter((account) => account.balanceAvailable && account.priceAvailable);
  if (accounts.length === 0) {
    totalBalanceNode.textContent = "—";
    totalBalanceNode.classList.remove("is-loading");
    balanceStateNode.textContent = "This Home account has no wallet yet.";
    balanceStateNode.hidden = false;
    deltaNode.hidden = true;
    return;
  }
  if (getPrivacyMode()) {
    totalBalanceNode.textContent = "••••••";
    totalBalanceNode.classList.remove("is-loading");
  } else if (pricedAssets.length === 0 && Object.keys(currentPrices).length === 0 && pricesUnavailable) {
    totalBalanceNode.textContent = "$—,———";
    totalBalanceNode.classList.remove("is-loading");
  } else if (pricedAssets.length === 0 && Object.keys(currentPrices).length === 0) {
    totalBalanceNode.textContent = "$—,———";
    totalBalanceNode.classList.add("is-loading");
  } else if (totalUsd === 0) {
    const funded = accounts.filter((account) => account.balanceAvailable && account.amount > 0);
    const elaAmount = funded
      .filter((account) => account.symbol === "ELA")
      .reduce((sum, account) => sum + account.amount, 0);
    if (elaAmount > 0) {
      totalBalanceNode.textContent = `${formatAmount(elaAmount)} ELA`;
    } else if (funded[0]) {
      totalBalanceNode.textContent = funded[0].symbol
        ? `${formatAmount(funded[0].amount)} ${funded[0].symbol}`
        : formatAmount(funded[0].amount);
    } else {
      totalBalanceNode.textContent = formatMoney(totalUsd, getDisplayCurrency(), currentPrices);
    }
    totalBalanceNode.classList.remove("is-loading");
  } else {
    totalBalanceNode.textContent = formatMoney(totalUsd, getDisplayCurrency(), currentPrices);
    totalBalanceNode.classList.remove("is-loading");
  }
  const delta = delta24h(accounts, currentPrices);
  deltaNode.hidden = pricedAssets.length === 0;
  deltaNode.classList.toggle("is-negative", delta < 0);
  if (deltaValueNode) {
    deltaValueNode.textContent = `${delta >= 0 ? "+" : ""}${delta.toFixed(2)}% · 24h`;
  }
  const missingPrices = accounts.filter((account) => account.balanceAvailable && account.amount > 0 && !account.priceAvailable).length;
  if (missingPrices > 0) {
    balanceStateNode.textContent = `${missingPrices} asset${missingPrices === 1 ? "" : "s"} without price; total may be incomplete.`;
  } else if (pricesUnavailable && Object.keys(currentPrices).length === 0) {
    balanceStateNode.textContent = "No approved price source configured.";
  } else if (pricesStale && Object.keys(currentPrices).length > 0) {
    balanceStateNode.textContent = "Using the latest cached market prices.";
  } else {
    balanceStateNode.textContent = "";
    balanceStateNode.hidden = true;
    return;
  }
  balanceStateNode.hidden = false;
}

function renderHeroAccount(accounts) {
  const account = selectedOrDefaultAccount(accounts);
  if (!accountCardNode) {
    return;
  }
  if (!account) {
    accountCardNode.hidden = true;
    heroSceneNode?.classList.remove("has-account-card");
    if (accountCardCopyNode) {
      accountCardCopyNode.replaceChildren();
    }
    return;
  }

  const privacy = getPrivacyMode();
  const addressText = cardAddressDisplay(account.address, { privacy });
  const networkText = cardNetworkLabel(account);
  const displayName = accountDisplayName(account);
  const selectionLabel = selectedAccountId ? `Selected · ${displayName}` : `Default · ${displayName}`;

  accountCardNode.hidden = false;
  heroSceneNode?.classList.add("has-account-card");
  accountCardNode.classList.toggle("is-selected", Boolean(selectedAccountId));
  accountCardNode.setAttribute("aria-label", `${selectionLabel}. ${networkText}`);
  accountCardNode.title = `${displayName} · ${account.address}`;

  if (accountCardAddressNode) {
    accountCardAddressNode.textContent = addressText;
    accountCardAddressNode.dataset.walletCopyAddress = account.address;
  }
  if (accountCardNameNode) {
    accountCardNameNode.textContent = displayName;
    accountCardNameNode.dir = "auto";
  }
  if (accountCardNetworkNode) {
    accountCardNetworkNode.textContent = networkText;
  }
  if (accountCardCopyNode) {
    accountCardCopyNode.replaceChildren(
      copyIconButton(account.address, `Copy ${displayName} address`),
    );
  }
}

function selectedOrDefaultAccount(accounts = buildViewAccounts()) {
  const selected = accounts.find((account) => account.account_id === selectedAccountId);
  if (selected) {
    return selected;
  }
  selectedAccountId = "";
  const defaultAccount = defaultWalletAccount(accounts);
  return defaultAccount || accounts[0] || null;
}

function defaultWalletAccount(accounts) {
  const preferredDefault = latestDefault("transaction_intent") || latestDefault("");
  return preferredDefault
    ? accounts.find((account) => accountMatchesDefault(account, preferredDefault)) || null
    : null;
}

function latestDefault(intent) {
  const defaults = intent
    ? currentDefaults.filter((item) => item.intent === intent)
    : currentDefaults;
  return defaults.reduce((latest, item) => {
    if (!latest || Number(item.set_at || 0) > Number(latest.set_at || 0)) {
      return item;
    }
    return latest;
  }, null);
}

function accountMatchesDefault(account, defaultAccount) {
  if (account.account_id === defaultAccount.account_id) {
    return true;
  }
  return Array.isArray(account.account_ids) && account.account_ids.includes(defaultAccount.account_id);
}

function renderAccounts(accounts) {
  accountsNode.replaceChildren();
  stateNode.textContent = `${accounts.length} address${accounts.length === 1 ? "" : "es"}`;
  if (accountActionsNode) {
    accountActionsNode.hidden = false;
  }
  if (accounts.length === 0) {
    accountsNode.append(emptyHero());
    return;
  }
  const displayedAccountId = selectedOrDefaultAccount(accounts)?.account_id || "";
  for (const account of accounts) {
    accountsNode.append(accountCard(account, displayedAccountId, {
      privacyMode: getPrivacyMode(),
      prices: currentPrices,
      displayCurrency: getDisplayCurrency(),
    }));
  }
}

function renderSettingsWallets(accounts) {
  const section = document.querySelector("#wallet-settings-wallets");
  const list = document.querySelector("#wallet-settings-wallet-list");
  const connected = accounts.filter(account => account.connector_id === "wallet-walletconnect");
  section.hidden = connected.length === 0;
  list.replaceChildren();
  for (const account of connected) {
    const display = walletDisplay(account);
    const row = document.createElement("div");
    row.className = "wallet-card-title";
    const name = textNode("p", display.name, "wallet-display-name");
    name.dir = "auto";
    row.append(name);
    const address = textNode("bdi", getPrivacyMode() ? "••••••" : shortAddress(account.address), "wallet-card-address");
    address.dir = "auto";
    row.append(address);
    list.append(row);
  }
}

function updateFlowButtons(accounts) {
  const empty = accounts.length === 0;
  const canSend = accounts.some((account) => canSendFromAccount(account));
  sendButton.disabled = empty;
  receiveButton.disabled = empty;
  if (sendButton) {
    sendButton.hidden = empty;
    sendButton.title = empty || canSend
      ? "Send"
      : "Wallet Send needs a built-in passkey address";
    sendButton.setAttribute("aria-description", sendButton.title);
  }
  if (receiveButton) {
    receiveButton.hidden = empty;
  }
  if (getStartedNode) {
    getStartedNode.hidden = !empty;
  }
}

async function openWalletEntry(inventoryId, current = () => true) {
  let inventory = currentInventory.unavailable ? null : currentInventory;
  if (!inventory || !Array.isArray(inventory.entries)) {
    try {
      inventory = await readWalletInventory(activeHomeToken);
    } catch {
      inventory = null;
    }
  }
  if (!current() || walletSelectionBlocked()) return false;
  const entry = inventory?.entries?.find(item => item.inventory_id === inventoryId);
  if (!entry) {
    focusSignersSection();
    return true;
  }
  const account = buildViewAccounts().find(item =>
    entry.accounts.some(record => item.account_ids.includes(record.account_id))
    || inventoryIdentityMatches(item, entry));
  if (account) {
    selectedAccountId = account.account_id;
    renderAll();
    accountCardNode.scrollIntoView({behavior:"smooth", block:"nearest"});
  }
  const row = methodsRowForInventory(inventoryId);
  if (row) {
    highlightInventoryRow(row);
  } else if (!account) {
    focusSignersSection();
  }
  return true;
}

function inventoryIdentityMatches(account, entry) {
  const address = readText(account.address);
  const entryAddress = readText(entry.address);
  if (!address || !entryAddress) return false;
  const namespaces = Array.isArray(account.chain_namespaces) && account.chain_namespaces.length
    ? account.chain_namespaces
    : [account.chain_namespace];
  if (!namespaces.includes(entry.chain_namespace)) return false;
  if (isEvmChainNamespace(entry.chain_namespace)) {
    return address.toLowerCase() === entryAddress.toLowerCase();
  }
  return address === entryAddress;
}

function methodsRowForInventory(inventoryId) {
  const methodsNode = document.querySelector("#wallet-methods");
  if (!methodsNode || typeof inventoryId !== "string" || !inventoryId) return null;
  return methodsNode.querySelector(`[data-wallet-inventory-id="${CSS.escape(inventoryId)}"]`);
}

function highlightInventoryRow(row) {
  row.classList.add("is-highlighted");
  row.scrollIntoView({ behavior: "auto", block: "nearest" });
  window.setTimeout(() => {
    row.classList.remove("is-highlighted");
  }, 1600);
}

function focusSignersSection() {
  if (!signersSection) {
    return;
  }
  signersSection.classList.add("is-highlighted");
  signersSection.scrollIntoView({ behavior: "smooth", block: "nearest" });
  window.setTimeout(() => {
    signersSection.classList.remove("is-highlighted");
  }, 1600);
}



function renderApprovalsBadge(pendingCount) {
  const badge = document.querySelector("#wallet-approvals-badge");
  const button = document.querySelector("#wallet-activity-open");
  const count = Math.max(0, Number(pendingCount) || 0);
  if (badge && button) {
    if (count <= 0) {
      badge.hidden = true;
      badge.textContent = "";
      button.setAttribute("aria-label", "Activity");
    } else {
      badge.hidden = false;
      badge.textContent = count > 9 ? "9+" : String(count);
      button.setAttribute(
        "aria-label",
        count === 1 ? "Activity, 1 pending" : `Activity, ${count} pending`,
      );
    }
  }
  if (window.parent !== window) {
    window.parent.postMessage(
      {
        type: "wallet:pending-count",
        count,
      },
      "*",
    );
  }
}

function openAccountDetail(accountId) {
  const account = buildViewAccounts().find((item) => item.account_id === accountId);
  if (!account) {
    return;
  }
  closeDrawers();
  selectedAccountId = selectedAccountId === accountId ? "" : accountId;
  renderAll();
}

function clearAccountSelection() {
  if (!selectedAccountId) {
    return;
  }
  selectedAccountId = "";
  renderAll();
}

async function copyText(value, purpose = "wallet.address") {
  const text = readText(value);
  if (!text) {
    throw new Error("Nothing to copy.");
  }
  await homeClipboard.writeText(text, { purpose });
}
