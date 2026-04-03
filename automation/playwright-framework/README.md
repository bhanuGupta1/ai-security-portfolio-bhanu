
# Run all tests (all browsers)
npm test

# Run Chromium only
npm run test:chromium

# Run in headed mode (see the browser)
npm run test:headed

# Debug mode (step through)
npm run test:debug

# View HTML report
npm run report
```

## Project Structure

```
playwright-framework/
├── tests/
│   ├── login.spec.ts          # 7 login tests
│   ├── inventory.spec.ts      # 4 product/inventory tests
│   ├── cart.spec.ts           # 7 cart operation tests
│   ├── checkout.spec.ts       # 7 checkout flow tests
│   └── sorting.spec.ts        # 4 sort verification tests
├── pages/
│   ├── LoginPage.ts           # Login page object
│   ├── InventoryPage.ts       # Inventory/products page object
│   ├── CartPage.ts            # Cart page object
│   └── CheckoutPage.ts        # Checkout page object
├── fixtures/
│   └── testData.json          # All test data (users, products, checkout)
├── playwright.config.ts       # Multi-browser config
├── tsconfig.json              # TypeScript config
└── package.json               # Scripts and dependencies
```

## Tools

- **Playwright** 1.58+
- **TypeScript** 5.x
- **Node.js** 20+
- **GitHub Actions** for CI/CD
