
# MetaScan – Digital Image Forensics & Privacy Analyzer

## Internship Details

 Intern ID : CIS467
 
 Full Name : Lathikka M 
 
 No. of Weeks : 4 weeks

Project Name: Digital Image Metadata Extractor and Privacy Analyzer (MetaScan)

Project Scope:

Develop a Python-based tool to extract and analyze image metadata (EXIF), identify sensitive information such as GPS location data, generate SHA-256 hashes for image integrity verification, compare image hashes, maintain analysis history, and generate PDF reports.


## About the Project

MetaScan is a web-based application developed to analyze digital image files and explore the information stored within them. Images can contain more information than what is visible to the user, such as camera details, date and time, image properties and sometimes GPS location.

This project focuses on extracting this information and helping users understand the privacy details that may be exposed when sharing images online.

Users can upload an image and view its available EXIF metadata, basic image information and privacy-related findings. The application also provides SHA-256 hash generation and hash comparison to check whether two image files have identical contents.

In addition, users can maintain a history of generated hashes and download PDF reports containing the important information obtained during image analysis.

## Features

### 1. Image Analysis
- Upload image files for analysis.
- Extract available EXIF metadata.
- Display image properties such as format, dimensions, file size and color mode.
- View the information in an organized format.

### 2. Privacy Analysis
- Check whether the uploaded image contains GPS information.
- Identify potentially sensitive metadata.
- Display privacy-related findings to help users understand the information embedded in their images.

### 3. Forensic Analysis
- Display different forensic indicators based on the uploaded image.
- Present analysis findings to help examine image characteristics.
- Provide basic information that can be useful during preliminary image inspection.

### 4. SHA-256 Hash Generation
- Generate a SHA-256 hash for an uploaded image.
- Use the generated hash as a digital fingerprint of the image file.
- View the generated hash for reference.

### 5. Hash Comparison
- Compare the SHA-256 hashes of two images.
- Identify whether the uploaded files have matching hash values.
- Display the comparison result clearly.

### 6. Hash History
- Store generated hash records in a local SQLite database.
- View previously generated hash records.
- Delete individual records or clear the history.

### 7. PDF Report Generation
- Generate a PDF report based on the image analysis.
- Include relevant image properties, extracted metadata, privacy findings and forensic indicators.
- Download the generated report for future reference.
- Access generated reports through the application's session-based Reports section.

## Technologies Used

| Technology | Purpose |
|---|---|
| HTML5 | Creating the webpage structure |
| CSS3 | Designing the user interface |
| JavaScript | Handling frontend interactions and API requests |
| Python | Backend programming |
| Flask | Connecting the frontend with the backend |
| SQLite | Maintaining hash history |
| Pillow | Reading image properties |
| ExifRead | Extracting EXIF metadata |
| hashlib | Generating SHA-256 hashes |
| ReportLab | Creating downloadable PDF reports |


The SQLite database is created automatically when the application runs.

## Supported Image Formats

The application supports the following formats:

- JPG / JPEG
- PNG
- TIFF
- WEBP
- BMP
- GIF

**Maximum upload size:** 10 MB.

## Installation and Execution

Follow these steps to run the project on your local system.

### Step 1: Clone the Repository

```bash
git clone https://github.com/Lathi-20/MetaScan.git
```

### Step 2: Open the Project Folder

```bash
cd MetaScan
```

### Step 3: Create a Virtual Environment

```bash
python -m venv venv
```

### Step 4: Activate the Environment

For Windows:

```bash
.\venv\Scripts\Activate.ps1
```

### Step 5: Install the Required Libraries

```bash
pip install -r requirements.txt
```

### Step 6: Start the Application

```bash
python app.py
```

### Step 7: Open in Browser

Open the following address in your browser:

`http://127.0.0.1:5000`

## How to Use MetaScan

1. Start the application using the Flask backend.
2. Open MetaScan in your browser.
3. Upload an image file using the image upload section.
4. View the extracted metadata and image properties.
5. Check the privacy analysis results and forensic indicators.
6. Generate a SHA-256 hash for the uploaded image.
7. Upload another image to compare its hash with the first image.
8. View or manage the generated hash history.
9. Generate and download the PDF analysis report.

## Important Notes

- Only metadata available in the uploaded image can be extracted. Some images may not contain EXIF information.
- Missing GPS or EXIF information does not necessarily mean that an image has been edited or manipulated.
- SHA-256 hash comparison checks whether two files have identical contents. Even a small change in a file produces a different hash.
- Forensic indicators provide preliminary observations and should not be considered definitive proof of image manipulation.
- Generated PDF reports are maintained in the current application session. Refreshing the browser clears the Reports section, but previously downloaded PDF files remain on the user's device.
- Hash history is stored locally in the SQLite database.

## Project Objective

The main objective of MetaScan is to understand how digital images store information beyond their visible content. Through this project, the focus is on learning image metadata extraction, identifying possible privacy exposure, generating SHA-256 hashes and maintaining basic image integrity records.

