# Update every field in the report .docx files with Microsoft Word and save PDFs.
# Called by report/build_report.py:  powershell -File report\export_pdf.ps1 <docx> [<docx> ...]
#
# For each file: open -> update all fields (page numbers, TOC, lists of figures/tables)
# -> update the tables of contents twice (filling them in can move page numbers)
# -> save the .docx -> save a .pdf next to it -> print the page count.
param([Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)][string[]]$Paths)

$ErrorActionPreference = "Stop"
$wdFormatPDF = 17          # WdSaveFormat.wdFormatPDF
$wdStatisticPages = 2      # WdStatistic.wdStatisticPages

$word = New-Object -ComObject Word.Application
$word.Visible = $false
$word.DisplayAlerts = 0    # never show a dialog (it would wait forever, invisibly)
try {
    foreach ($path in $Paths) {
        $full = (Resolve-Path $path).Path
        $pdf = [System.IO.Path]::ChangeExtension($full, ".pdf")
        $doc = $word.Documents.Open($full, $false, $false)
        try {
            [void]$doc.Fields.Update()
            foreach ($toc in $doc.TablesOfContents) { [void]$toc.Update() }
            [void]$doc.Fields.Update()
            foreach ($toc in $doc.TablesOfContents) { [void]$toc.Update() }
            $doc.Save()
            $doc.SaveAs2($pdf, $wdFormatPDF)
            $pages = $doc.ComputeStatistics($wdStatisticPages)
            Write-Output ("  {0}: {1} pages -> {2}" -f (Split-Path $full -Leaf), $pages, (Split-Path $pdf -Leaf))
        }
        finally {
            $doc.Close($false)
        }
    }
}
finally {
    $word.Quit()
    [void][System.Runtime.InteropServices.Marshal]::ReleaseComObject($word)
}
