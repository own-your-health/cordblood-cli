select GetListFormQuery('14301',1,'{!Account_Transaction_LedgerObj.BillingProfileId} = {BILLING_PROFILE_ID} AND 1=1 AND CASE UPPER({!Account_Transaction_LedgerObj.TransactionType})
                          WHEN ''INVOICE'' THEN (SELECT {!InvoiceObj.ApprovalStatus}
                              WHERE {!InvoiceObj.Id} = {!Account_Transaction_LedgerObj.TransactionId})
                          ELSE ''APPROVED''
                       END = ''APPROVED''  AND UPPER({!Account_Transaction_LedgerObj.TransactionType}) IN (''INVOICE'',''PAYMENT'',''CREDIT'',''REFUND PAYMENT'') ',null,null,'{!Account_Transaction_LedgerObj.TransactionType} as InvoiceDownloadIcon, {!Account_Transaction_LedgerObj.TransactionType} as TransactionType, Case UPPER({!Account_Transaction_LedgerObj.TransactionType})
            WHEN ''INVOICE''
            THEN (
              SELECT {!InvoiceObj.PdfCreatedDate} 
              WHERE {!InvoiceObj.Id} = {!Account_Transaction_LedgerObj.TransactionId}
            )
      END as FileDate',null,0,0,null) as query from dual
