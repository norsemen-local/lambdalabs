// SecureLife Insurance Portal - JavaScript Enhancements

document.addEventListener('DOMContentLoaded', function() {
    // Change the page title
    document.title = 'SecureLife Insurance - Document Upload Portal';
    
    // Change the main heading
    const heading = document.querySelector('h2');
    if (heading) {
        heading.textContent = 'Document Upload Portal';
    }
    
    // Change the file input label
    const fileLabel = document.querySelector('label[for="index_file"]');
    if (fileLabel) {
        fileLabel.textContent = 'Select Insurance Document:';
    }
    
    // Find the file input row and add insurance-specific fields before it
    const fileRow = fileLabel ? fileLabel.closest('tr') : null;
    if (fileRow) {
        // Add Document Type dropdown
        const docTypeRow = document.createElement('tr');
        docTypeRow.innerHTML = `
            <td class="tdLabel">
                <label for="doc_type" class="label">Document Type:</label>
            </td>
            <td class="tdInput">
                <select id="doc_type" name="documentType" style="padding: 8px; border: 2px solid #d1d5db; border-radius: 6px; font-size: 14px; width: 100%; background: #f9fafb;">
                    <option value="">-- Select Document Type --</option>
                    <option value="claim">Insurance Claim</option>
                    <option value="policy">Policy Document</option>
                    <option value="medical">Medical Records</option>
                    <option value="accident">Accident Report</option>
                    <option value="proof">Proof of Loss</option>
                    <option value="other">Other Supporting Documents</option>
                </select>
            </td>
        `;
        fileRow.parentNode.insertBefore(docTypeRow, fileRow);
        
        // Add Policy Number field
        const policyRow = document.createElement('tr');
        policyRow.innerHTML = `
            <td class="tdLabel">
                <label for="policy_number" class="label">Policy Number:</label>
            </td>
            <td class="tdInput">
                <input type="text" id="policy_number" name="policyNumber" placeholder="e.g. SL-123456-789" 
                       style="padding: 8px; border: 2px solid #d1d5db; border-radius: 6px; font-size: 14px; width: 100%; background: #f9fafb;" />
            </td>
        `;
        fileRow.parentNode.insertBefore(policyRow, fileRow);
        
        // Add Customer Name field
        const nameRow = document.createElement('tr');
        nameRow.innerHTML = `
            <td class="tdLabel">
                <label for="customer_name" class="label">Customer Name:</label>
            </td>
            <td class="tdInput">
                <input type="text" id="customer_name" name="customerName" placeholder="Enter full legal name" 
                       style="padding: 8px; border: 2px solid #d1d5db; border-radius: 6px; font-size: 14px; width: 100%; background: #f9fafb;" />
            </td>
        `;
        fileRow.parentNode.insertBefore(nameRow, fileRow);
    }
    
    // Add Terms and Conditions checkbox before submit
    const submitRow = document.querySelector('tr:has(.submit-button)') || 
                     document.querySelector('.formButton').closest('tr');
    if (submitRow) {
        const termsRow = document.createElement('tr');
        termsRow.innerHTML = `
            <td colspan="2" style="padding: 15px 0;">
                <div style="background: #fef3c7; border: 1px solid #f59e0b; border-radius: 6px; padding: 15px; margin-bottom: 15px;">
                    <label style="display: flex; align-items: flex-start; gap: 10px; cursor: pointer;">
                        <input type="checkbox" id="terms_checkbox" style="margin-top: 3px;" />
                        <span style="font-size: 14px; line-height: 1.4;">
                            I acknowledge that I am authorized to upload these documents on behalf of the policyholder. 
                            I understand that all uploaded documents will be securely processed and used only for 
                            insurance claim processing and policy administration purposes.
                        </span>
                    </label>
                </div>
            </td>
        `;
        submitRow.parentNode.insertBefore(termsRow, submitRow);
        
        // Disable submit button initially
        const submitButton = document.querySelector('.submit-button');
        if (submitButton) {
            submitButton.disabled = true;
            submitButton.style.opacity = '0.6';
            submitButton.style.cursor = 'not-allowed';
            submitButton.value = 'Please Accept Terms First';
            
            // Enable submit when checkbox is checked
            const termsCheckbox = document.getElementById('terms_checkbox');
            if (termsCheckbox) {
                termsCheckbox.addEventListener('change', function() {
                    if (this.checked) {
                        submitButton.disabled = false;
                        submitButton.style.opacity = '1';
                        submitButton.style.cursor = 'pointer';
                        submitButton.value = 'Upload Document';
                    } else {
                        submitButton.disabled = true;
                        submitButton.style.opacity = '0.6';
                        submitButton.style.cursor = 'not-allowed';
                        submitButton.value = 'Please Accept Terms First';
                    }
                });
            }
        }
    }
    
    // Add some helpful tooltips and validation styling
    const inputs = document.querySelectorAll('input, select');
    inputs.forEach(input => {
        if (input.type !== 'submit' && input.type !== 'checkbox') {
            input.addEventListener('focus', function() {
                this.style.borderColor = '#3b82f6';
                this.style.boxShadow = '0 0 0 3px rgba(59, 130, 246, 0.1)';
            });
            
            input.addEventListener('blur', function() {
                this.style.borderColor = '#d1d5db';
                this.style.boxShadow = 'none';
            });
        }
    });
    
    // Add a loading state to the form submission
    const form = document.querySelector('form');
    if (form) {
        form.addEventListener('submit', function() {
            const submitButton = document.querySelector('.submit-button');
            if (submitButton && !submitButton.disabled) {
                submitButton.value = 'Uploading...';
                submitButton.disabled = true;
                submitButton.style.opacity = '0.8';
                submitButton.innerHTML = '🔄 Processing Upload...';
            }
        });
    }
    
    // Console message for demonstration purposes
    console.log('🛡️ SecureLife Insurance Portal loaded successfully');
    console.log('🔒 All uploads are securely processed');
    console.log('📋 Form enhancements active');
});

// Add some realistic browser behavior
window.addEventListener('load', function() {
    // Simulate a brief loading delay for realism
    setTimeout(function() {
        const loadingIndicator = document.createElement('div');
        loadingIndicator.style.cssText = `
            position: fixed;
            top: 85px;
            right: 20px;
            background: #10b981;
            color: white;
            padding: 8px 16px;
            border-radius: 6px;
            font-size: 14px;
            z-index: 1001;
            animation: fadeInOut 3s ease-in-out;
        `;
        loadingIndicator.textContent = '✅ Portal Ready - Secure Connection Established';
        document.body.appendChild(loadingIndicator);
        
        // Add the fade animation
        const style = document.createElement('style');
        style.textContent = `
            @keyframes fadeInOut {
                0% { opacity: 0; transform: translateY(-10px); }
                20% { opacity: 1; transform: translateY(0); }
                80% { opacity: 1; transform: translateY(0); }
                100% { opacity: 0; transform: translateY(-10px); }
            }
        `;
        document.head.appendChild(style);
        
        // Remove the indicator after animation
        setTimeout(function() {
            if (loadingIndicator.parentNode) {
                loadingIndicator.parentNode.removeChild(loadingIndicator);
            }
        }, 3000);
    }, 500);
});
