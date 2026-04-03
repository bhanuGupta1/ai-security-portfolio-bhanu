  get backHomeButton() {
    return cy.get('[data-test="back-to-products"]');
  }

  // Actions — Step One
  fillCheckoutInfo(firstName, lastName, postalCode) {
    if (firstName) this.firstNameInput.clear().type(firstName);
    if (lastName) this.lastNameInput.clear().type(lastName);
    if (postalCode) this.postalCodeInput.clear().type(postalCode);
  }

  clickContinue() {
    this.continueButton.click();
  }

  clickCancel() {
    this.cancelButton.click();
  }

  // Actions — Step Two
  clickFinish() {
    this.finishButton.click();
  }

  // Actions — Complete
  clickBackHome() {
    this.backHomeButton.click();
  }

  // Assertions
  verifyStepOneLoaded() {
    cy.url().should('include', '/checkout-step-one.html');
  }

  verifyStepTwoLoaded() {
    cy.url().should('include', '/checkout-step-two.html');
  }

  verifyCompleteLoaded() {
    cy.url().should('include', '/checkout-complete.html');
    this.completeHeader.should('have.text', 'Thank you for your order!');
  }

  verifyErrorMessage(expectedText) {
    this.errorMessage.should('be.visible').and('contain.text', expectedText);
  }

  verifySummaryItemCount(count) {
    this.summaryItems.should('have.length', count);
  }

  verifyTotalExists() {
    this.totalLabel.should('be.visible');
  }
}

export default new CheckoutPage();
