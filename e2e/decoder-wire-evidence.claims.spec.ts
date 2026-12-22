import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

test('decoder evidence shows the selected ciphertext order and exact bytes', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto('.');
  await page.getByRole('button', { name: 'Run published vectors' }).click();
  await page.getByRole('button', { name: 'Continue to the identity digest' }).click();
  await page.getByRole('button', { name: 'Build Z_A and sign' }).click();
  await page.getByRole('button', { name: 'Continue to ciphertext and nonce reuse' }).click();

  const plaintext = page.getByRole('textbox', { name: 'Plaintext', exact: true });
  const encrypt = page.getByRole('button', { name: 'Encrypt once' });
  const wireOrder = page.getByLabel('Bytes sent on the wire');
  const decoderOrder = page.getByLabel('Decoder expects');
  const evidence = page.locator('#decoder-wire-evidence');
  const count = evidence.locator('#decoder-wire-count');
  const hex = evidence.locator('#decoder-wire-hex');
  const verdict = page.locator('#order-verdict');

  await plaintext.fill('Café\n🔐');
  await encrypt.click();
  await evidence.locator('summary').press('Enter');
  const c1 = await page.locator('#component-c1').innerText();
  const c2 = await page.locator('#component-c2').innerText();
  const c3 = await page.locator('#component-c3').innerText();
  expect([c1.length, c2.length, c3.length]).toEqual([130, 20, 64]);

  await expect(count).toHaveText('C1C3C2 · 107 bytes');
  await expect(hex).toHaveText(c1 + c3 + c2);
  await expect(verdict).toHaveAttribute('data-state', 'pass');
  await wireOrder.selectOption('C1C2C3');
  await expect(count).toHaveText('C1C2C3 · 107 bytes');
  await expect(hex).toHaveText(c1 + c2 + c3);
  await expect(verdict).toHaveAttribute('data-state', 'fail');
  await decoderOrder.selectOption('C1C2C3');
  await expect(verdict).toHaveAttribute('data-state', 'pass');

  await plaintext.fill('');
  await expect(evidence).toBeHidden();
  await encrypt.click();
  const emptyWire = await hex.innerText();
  await expect(count).toHaveText('C1C2C3 · 97 bytes');
  await wireOrder.selectOption('C1C3C2');
  await expect(count).toHaveText('C1C3C2 · 97 bytes');
  await expect(hex).toHaveText(emptyWire);
  await expect(verdict).toHaveAttribute('data-state', 'pass');

  const scan = await new AxeBuilder({ page }).include('[aria-labelledby="orders-title"]')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
