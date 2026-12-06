import test from 'node:test';
import { createHash } from 'node:crypto';
import { LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA } from '../capsules/home/browser/recovery-kit-file.js';
import assert from 'node:assert/strict';
import { mkdir } from 'node:fs/promises';
import { chromium, startSystemFixtureServer, jsonResponse, makeAppearanceRecord, makeSystemSummary } from './system-uiux-fixture.mjs';
import { productSmokeLaunchOptions } from './product-smoke-browser.mjs';

async function exerciseRecoverySave({ summaryFails = false, localArchive = false }) {
  let exported = false, summaryReads = 0, releaseInitialStatus = null;
  const initialStatusGate = new Promise(resolve => { releaseInitialStatus = resolve; });
  let statusHeldOnce = false;
  let localEnabled = false;
  let importDigest;
  const account = { principal_id: 'person:fixture', localhost_root: 'localhost://fixture' };
  const reference = { schema: LOCAL_RECOVERY_KIT_REFERENCE_SCHEMA, has_profile: false, kind: 'package', ...account,
    sha256: 'a'.repeat(64), filename: 'a'.repeat(64) + '.json', capability: 'c'.repeat(64), bytes: 64_000_000 };
  const server = await startSystemFixtureServer({
    title: 'Recovery download regression',
    hostScript: `addEventListener('message', event => {
      if (event.data?.type === 'elastos.home.passkey-step-up.request/v1') {
        window.lastApproval = event.data.request;
        event.source.postMessage({
        type: 'elastos.home.passkey-step-up.result/v1', requestId: event.data.requestId, stepUpToken: 'fixture-step-up'
      }, '*');
      }
    });`,
    onApiRequest: async ({ request, response, url }) => {
      if (url.pathname === '/api/apps/system/summary') {
        summaryReads++;
        if (exported && summaryFails) { jsonResponse(response, {}, 503); return true; }
        const summary = makeSystemSummary(makeAppearanceRecord());
        summary.identity.profile_readiness.status = exported ? 'ready' : 'setup_required';
        summary.identity.profile_setup_display_name = 'Fixture Profile';
        jsonResponse(response, summary); return true;
      }
      if (url.pathname === '/api/auth/recovery/status') {
        if (!statusHeldOnce) {
          statusHeldOnce = true;
          await initialStatusGate;
        }
        jsonResponse(response, { principal_id: 'person:fixture', localhost_root: 'localhost://fixture', recovery_configured: true,
          recovery_download_available: true, protection_configured: true,
          ...(url.searchParams.get('include_local_archive') === 'true' ? { local_archive_export_available: localEnabled } : {}) }); return true;
      }
      if (url.pathname === '/api/auth/recovery/full-export') {
        let body = ''; for await (const part of request) body += part;
        const input = JSON.parse(body);
        assert.equal(input.download_password, 'fixture password');
        if (input.save_to_home) {
          assert(localEnabled);
          assert.equal(input.step_up_token, 'fixture-step-up');
          jsonResponse(response, reference); return true;
        }
        assert.equal(input.profile_display_name, 'Fixture Profile');
        exported = true;
        // The Rust package round-trip regression proves this metadata belongs to the encrypted Kit.
        jsonResponse(response, { schema: 'elastos.full-recovery-bundle.package/v1', principal_id: 'person:fixture',
          included: { people_identity: true }, protection: { cipher: 'aes-256-gcm' } }); return true;
      }
      if (url.pathname === '/api/auth/recovery/full-import') {
        let body = ''; for await (const part of request) body += part;
        const input = JSON.parse(body);
        assert.deepEqual(input.package, reference);
        assert.equal(Object.hasOwn(input, 'require_profile'), false);
        assert.equal(input.password, 'fixture password');
        assert.equal(request.headers['x-elastos-step-up-token'], 'fixture-step-up');
        importDigest = 'sha256:' + createHash('sha256').update(body).digest('hex');
        jsonResponse(response, { schema: 'elastos.full-recovery-bundle.import.response/v2',
          wallet_restore: { status: 'complete' }, people_identity_restore: { status: 'absent' }, runtime_audit: { status: 'complete' } });
        return true;
      }
      return false;
    },
  });
  const browser = await chromium.launch({ headless: true, ...productSmokeLaunchOptions() });
  try {
    const page = await browser.newPage({ viewport: { width: 1050, height: 900 } });
    // Exercise the full System module and real event handlers, with fixture authority responses.
    await page.route('**/fixture?*', async route => {
      const response = await route.fetch();
      await route.fulfill({ response, body: (await response.text()).replace('sandbox="allow-forms', 'sandbox="allow-downloads allow-forms') });
    });
    await page.goto(`${server.baseUrl}/fixture?settings=security`);
    const frame = page.frameLocator('#system-frame');
    await frame.locator('#recovery-profile-setup').waitFor({ state: 'visible' });
    assert.equal(
      await frame.locator('#recovery-download').isDisabled(),
      true,
      'Recovery download stays disabled until recovery status has settled',
    );
    await frame.locator('#recovery-password').focus();
    releaseInitialStatus();
    await frame.locator('#recovery-download:not([disabled])').waitFor({ timeout: 5000 });
    assert.equal(
      await frame.locator(':focus').getAttribute('id'),
      'recovery-password',
      'Late recovery status arrival keeps focus on the active input',
    );
    const note = frame.locator('[data-field="recovery-note"]');
    if (localArchive) {
      const saveLocal = frame.getByRole('button', { name: 'Save kit on Home computer', exact: true });
      assert.equal(await saveLocal.isVisible(), false);
      localEnabled = true;
      await page.reload();
      await saveLocal.waitFor();
      await frame.locator('#recovery-password').fill('fixture password');
      let downloaded = false;
      page.on('download', () => { downloaded = true; });
      await saveLocal.click();
      await note.filter({ hasText: 'recovery-kit-transfer/' + reference.filename }).waitFor();
      const receipt = await note.textContent();
      assert(receipt.includes('private offline storage') && receipt.includes('stage --file'));
      assert(!receipt.includes(reference.capability));
      assert.equal(await page.evaluate(() => window.lastApproval.save_to_home), true);
      assert.equal(downloaded, false);
      await frame.locator('#recovery-password').fill('fixture password');
      await frame.locator('#recovery-import').setInputFiles({ name: 'fixture.reference.json',
        mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(reference)) });
      await note.filter({ hasText: 'Recovery Kit imported.' }).waitFor();
      assert.equal(await page.evaluate(() => window.lastApproval.request_sha256), importDigest);
      return;
    }
    await frame.locator('#recovery-password').fill('fixture password');
    const download = page.waitForEvent('download', { timeout: 10000 });
    await frame.locator('#recovery-download').click();
    await download;
    await note.filter({ hasText: 'It includes your Profile.' }).waitFor({ timeout: 5000 });
    await frame.locator('#recovery-profile-setup').waitFor({ state: 'hidden', timeout: 5000 });
    assert.match(await note.textContent(), /Store it offline\. It includes your Profile\./);
    assert.doesNotMatch(await note.textContent(), /Refresh System/);
    assert(summaryReads >= 2, 'System refreshes setup state without a page refresh');
    assert.equal(await frame.locator('#recovery-password').inputValue(), '');
    if (process.env.PRODUCT_FAULT_PICTURES) {
      await mkdir(process.env.PRODUCT_FAULT_PICTURES, { recursive: true });
      await page.screenshot({ path: `${process.env.PRODUCT_FAULT_PICTURES}/99-recovery-${summaryFails ? 'summary-unavailable' : 'ready'}.png` });
      await page.setViewportSize({ width: 390, height: 844 });
      await note.scrollIntoViewIfNeeded();
      await page.screenshot({ path: `${process.env.PRODUCT_FAULT_PICTURES}/99-recovery-phone-${summaryFails ? 'summary-unavailable' : 'ready'}.png` });
    }
  } finally { releaseInitialStatus?.(); await browser.close(); await server.close(); }
}
for (const summaryFails of [false, true]) {
  test(`password Kit keeps Profile confirmation and updates setup in place (summary failure ${summaryFails})`,
    { timeout: 30000 }, () => exerciseRecoverySave({ summaryFails }));
}
test('System saves a local archive, explains offline collection and imports its private reference',
  { timeout: 30000 }, () => exerciseRecoverySave({ localArchive: true }));
