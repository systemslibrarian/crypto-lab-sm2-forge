import AxeBuilder from '@axe-core/playwright';
import { expect, test } from '@playwright/test';

for (const width of [390, 1280]) {
  test(`skip to content focuses the reference lesson at ${width}px`, async ({ page }) => {
    await page.setViewportSize({ width, height: 800 });
    await page.goto('./');
    await page.keyboard.press('Tab');
    const bypass = page.getByRole('link', { name: 'Skip to content', exact: true });
    await expect(bypass).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('main')).toBeFocused();
    await page.keyboard.press('Tab');
    await expect(page.getByRole('button', { name: 'Run published vectors' })).toBeFocused();
  });
}

test('the reference explanation identifies the two gated workbenches', async ({ page }) => {
  await page.goto('./');
  const curve = page.getByRole('region', { name: 'Check the specified curve against published examples' });
  await expect(curve.getByText('The Signature workbench opens after both published examples pass.')).toBeVisible();
  const signature = page.getByRole('button', { name: 'The Signature', exact: true });
  const ciphertext = page.getByRole('button', { name: 'Ciphertext + Break', exact: true });
  await expect(signature).toBeDisabled();
  await expect(ciphertext).toBeDisabled();
  await page.getByRole('button', { name: 'Run published vectors' }).click();
  await expect(signature).toBeEnabled();
  await expect(ciphertext).toBeDisabled();
  await page.getByRole('button', { name: 'Continue to the identity digest' }).click();
  await page.getByRole('button', { name: 'Build Z_A and sign' }).click();
  await expect(ciphertext).toBeEnabled();
  const scan = await new AxeBuilder({ page }).include('main')
    .withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();
  expect(scan.violations).toEqual([]);
});
