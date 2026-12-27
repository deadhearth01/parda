//! Prompts as people really type them, written by hand: the text and the
//! values in it that must not be sent.

pub static PROMPTS: &[(&str, &[&str])] = &[
    (
        "hey can u write a leave application for me, name is suresh kumar, emp id 48213, need leave from 3rd to 7th",
        &["suresh kumar", "48213"],
    ),
    (
        "Fix the grammar: \"I am Anjali Menon, resident of B-204, Prestige Towers, Koramangala, Bangalore 560034\"",
        &["Anjali Menon", "560034", "B-204"],
    ),
    (
        "my aadhar is 8834 2211 9076 and pan is BQZPK4412L pls fill this form",
        &["8834 2211 9076", "BQZPK4412L"],
    ),
    (
        "Draft a cover letter. I'm Karthikeyan Balasubramanian, karthik.bala@protonmail.com, +91-9845012345",
        &[
            "Karthikeyan Balasubramanian",
            "karthik.bala@protonmail.com",
            "9845012345",
        ],
    ),
    (
        "bhai mera number 9811098110 hai, usko bhej de",
        &["9811098110"],
    ),
    ("Send 5000 to rohan.d@okicici", &["rohan.d@okicici"]),
    (
        "Summarise this email from Dr. Neelima Rao: \"The patient, Mr. Abdul Rasheed (MRN 00482913), has diabetes.\"",
        &["Neelima Rao", "Abdul Rasheed", "00482913"],
    ),
    (
        "My SSN is 536-22-8841 and DOB is March 4, 1988. Is this enough for the W-4?",
        &["536-22-8841", "March 4, 1988"],
    ),
    (
        "the wifi password at our flat is Tiger@Lily99",
        &["Tiger@Lily99"],
    ),
    ("login: admin password: Winter2024!", &["Winter2024!"]),
    (
        "export OPENAI_API_KEY=sk-proj-Zk29dLqP0aYw7RtXv3NcMs8HbTgJfE51",
        &["sk-proj-Zk29dLqP0aYw7RtXv3NcMs8HbTgJfE51"],
    ),
    (
        "DATABASE_URL=postgresql://svc_app:Yx7!kQ2p@prod-db.acme.internal:5432/main",
        &["Yx7!kQ2p"],
    ),
    (
        "Why does this fail? curl -H \"Authorization: Bearer 7f3a9c1e5b8d2046af91c3e7d5b80a12\" https://api.acme.dev/v1/me",
        &["7f3a9c1e5b8d2046af91c3e7d5b80a12"],
    ),
    (
        "Please book a cab for Meera Krishnan from 14, Lodhi Road, New Delhi 110003 to the airport",
        &["Meera Krishnan", "14, Lodhi Road"],
    ),
    (
        "Write a rent agreement between Harish Chandra Joshi (landlord) and Fernandes Agnelo (tenant)",
        &["Harish Chandra Joshi", "Fernandes Agnelo"],
    ),
    (
        "customer called from 044 2815 4477, wants refund on card ending, full card 4539 1488 0343 6467",
        &["044 2815 4477", "4539 1488 0343 6467"],
    ),
    (
        "Transfer to HDFC a/c 50100234567891 IFSC HDFC0000123, name Lakshmi Traders",
        &["50100234567891", "HDFC0000123"],
    ),
    (
        "Translate to Tamil: My daughter Aadhya studies in class 5",
        &["Aadhya"],
    ),
    (
        "What visa do I need? My passport is N4482190, expires 2029",
        &["N4482190"],
    ),
    (
        "write a reply to priya she is asking about the invoice",
        &["priya"],
    ),
    ("Can you ask Grace if the report is ready?", &["Grace"]),
    (
        "Mark said he will be late, so tell Will to start",
        &["Mark", "Will"],
    ),
    (
        "Interview feedback: Tanmay was sharp. Tanmay knows Rust well.",
        &["Tanmay"],
    ),
    (
        "{\"customer\":{\"first_name\":\"Oluwadamilola\",\"last_name\":\"Bankole\",\"phone\":\"+2348031234567\"}}",
        &["Oluwadamilola", "Bankole", "+2348031234567"],
    ),
    (
        "name,email,phone\nVivek Oberoi,vivek.o@corp.in,9900112233\nSana Mirza,sana@corp.in,9900445566",
        &[
            "Vivek Oberoi",
            "vivek.o@corp.in",
            "9900112233",
            "Sana Mirza",
            "9900445566",
        ],
    ),
    (
        "Hi Team,\n\nPFA the salary slip of Mr. Devendra Pratap Singh (UAN 100904319456).\n\nRegards,\nNandita",
        &["Devendra Pratap Singh", "100904319456", "Nandita"],
    ),
    (
        "call me at (212) 555-0187 ext 42 or 646.555.0123",
        &["(212) 555-0187", "646.555.0123"],
    ),
    (
        "Ship it to 221B Baker Street, London NW1 6XE, UK",
        &["221B Baker Street", "NW1 6XE"],
    ),
    (
        "I live at 1600 Pennsylvania Avenue NW, Washington, DC 20500",
        &["1600 Pennsylvania Avenue", "20500"],
    ),
    (
        "Meine Adresse ist Lindenstraße 45, 10969 Berlin. Ich heiße Jürgen Weißmann.",
        &["Lindenstraße 45", "Jürgen Weißmann"],
    ),
    (
        "Je m'appelle Amélie Rousseau et mon numéro est le 06 12 34 56 78",
        &["Amélie Rousseau", "06 12 34 56 78"],
    ),
    (
        "Me llamo Lucía Fernández y mi DNI es 48291736Y",
        &["Lucía Fernández", "48291736Y"],
    ),
    (
        "मेरा नाम राहुल शर्मा है और मेरा फोन नंबर 9876501234 है",
        &["राहुल शर्मा", "9876501234"],
    ),
    ("मेरा आधार नंबर ५६७८ ९०१२ ३४५६ है", &["५६७८ ९०१२ ३४५६"]),
    (
        "我叫王小明，电话是 +86 138 1234 5678",
        &["王小明", "138 1234 5678"],
    ),
    (
        "Email me: ravi dot shankar at gmail dot com",
        &["ravi dot shankar at gmail dot com"],
    ),
    (
        "contact sales[at]acme[dot]co[dot]in for a quote",
        &["sales[at]acme[dot]co[dot]in"],
    ),
    ("OTP 482913 is not working on my HDFC app", &["482913"]),
    ("my atm pin is 4471, is it easy to guess?", &["4471"]),
    ("cvv 221 exp 09/27", &["221"]),
    (
        "the server at 10.24.8.117 is down, ssh root@172.16.4.20",
        &["10.24.8.117", "172.16.4.20"],
    ),
    ("My car KA 03 MZ 7781 got a challan", &["KA 03 MZ 7781"]),
    (
        "RC book: TN09BY4432, owner Senthil Nathan",
        &["TN09BY4432", "Senthil Nathan"],
    ),
    (
        "Her insta is @ananya.sketches and she is 19",
        &["ananya.sketches"],
    ),
    ("telegram: @cryptoking_88", &["cryptoking_88"]),
    (
        "btc wallet bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        &["bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"],
    ),
    (
        "Recovery phrase: legal winner thank year wave sausage worth useful legal winner thank yellow",
        &["legal winner thank year wave"],
    ),
    (
        "GSTIN 29ABCDE1234F2Z5 is wrong on the invoice, correct it",
        &["29ABCDE1234F2Z5"],
    ),
    (
        "Policy no. LIC/7782-44190 matured last month, nominee: Savitri Devi",
        &["7782-44190", "Savitri Devi"],
    ),
    (
        "student Arnav (roll no 21BCE10432) wants a recheck",
        &["Arnav", "21BCE10432"],
    ),
    (
        "Prescription for Baby Kiara, 3 yrs, father Siddhant Malhotra",
        &["Siddhant Malhotra"],
    ),
    (
        "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----",
        &["b3BlbnNzaC1rZXktdjEAAAAABG5vbmU="],
    ),
    (
        "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        &["wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"],
    ),
    (
        "AccountKey=Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq==;EndpointSuffix=core.windows.net",
        &["Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq=="],
    ),
    (
        "STRIPE_SECRET=sk_live_51HcYb2KqZ9aBcDeFgHiJk",
        &["sk_live_51HcYb2KqZ9aBcDeFgHiJk"],
    ),
    (
        "def connect():\n    return db.connect(user='app', password='s3cr3t-Pa55', host='db1')",
        &["s3cr3t-Pa55"],
    ),
    (
        "smtp:\n  user: noreply@acme.in\n  pass: \"Mail#2024\"",
        &["Mail#2024", "noreply@acme.in"],
    ),
    (
        "I met Zainab and her brother Tariq at Phoenix Mall",
        &["Zainab", "Tariq"],
    ),
    (
        "Minutes: Present - Ramakrishna Hegde, Lata M., Farooq Abdullah. Absent - Joel",
        &["Ramakrishna Hegde", "Farooq Abdullah", "Joel"],
    ),
    (
        "K Srinivasan sir ne bola hai ki file bhej do",
        &["Srinivasan"],
    ),
    (
        "Attn: Ms. Tenzing Choden, Paro, Bhutan",
        &["Tenzing Choden"],
    ),
    (
        "From: Bartholomew Higginbotham <bart.h@example.net>\nTo: undisclosed",
        &["Bartholomew Higginbotham", "bart.h@example.net"],
    ),
    (
        "Obituary for my grandfather Raghunath Prasad Tripathi, born 12-08-1941",
        &["Raghunath Prasad Tripathi", "12-08-1941"],
    ),
    (
        "Please verify IBAN DE44 5001 0517 5407 3249 31",
        &["DE44 5001 0517 5407 3249 31"],
    ),
    ("sort code 20-00-00 account 55779911", &["55779911"]),
    (
        "routing 021000021, account number 483920174652",
        &["021000021", "483920174652"],
    ),
    (
        "Location 28.6139, 77.2090 is my home",
        &["28.6139, 77.2090"],
    ),
    (
        "IMEI: 356938035643809 stolen phone FIR draft",
        &["356938035643809"],
    ),
    (
        "device mac 3c:22:fb:9a:01:7e not getting ip",
        &["3c:22:fb:9a:01:7e"],
    ),
    (
        "https://meet.acme.in/j/882?pwd=ZkQ2dWs5 join here",
        &["ZkQ2dWs5"],
    ),
    (
        "reset link: https://app.acme.in/reset?token=9f8e7d6c5b4a",
        &["9f8e7d6c5b4a"],
    ),
    (
        "my flat no is 1203, Tower C, Godrej Woods, Sector 43, Noida 201301",
        &["1203, Tower C", "201301"],
    ),
    (
        "Write a complaint: electricity meter at H.No. 4-7-112/A, Himayat Nagar, Hyderabad - 500029",
        &["4-7-112/A", "500029"],
    ),
    ("Contact: Sunita (wife) 98 1009 8100", &["Sunita"]),
    (
        "my phone is nine eight one one zero nine eight one one zero",
        &["nine eight one one zero nine eight one one zero"],
    ),
    (
        "Kya Mohammad Ashfaq Ansari ka PAN card verify ho gaya?",
        &["Mohammad Ashfaq Ansari"],
    ),
    (
        "Divyanshi's birthday is on 12 March, suggest gifts",
        &["Divyanshi"],
    ),
    (
        "Email Jean-Baptiste Lefèvre and Søren Kjærgaard about the merger",
        &["Jean-Baptiste Lefèvre", "Søren Kjærgaard"],
    ),
    (
        "Patient: ROHINI DESHMUKH  Age: 41  Ph: 98230-11223",
        &["ROHINI DESHMUKH", "98230-11223"],
    ),
    (
        "RE: Final settlement - Ganesh Iyer - E10934",
        &["Ganesh Iyer"],
    ),
    ("tell mummy that Chintu will come at 5", &["Chintu"]),
    (
        "i am dating a guy named arjun, he is ignoring me",
        &["arjun"],
    ),
    (
        "my ex vikram keeps calling me what should i do",
        &["vikram"],
    ),
    (
        "our CEO Satyanarayana Chowdary resigned today",
        &["Satyanarayana Chowdary"],
    ),
    (
        "Prepare slides for client Meridian Foods; contact person is Ritesh Agarwal",
        &["Ritesh Agarwal"],
    ),
    (
        "Nominee details: Name - Usha Rani, Relation - Mother, DOB - 04/11/1962",
        &["Usha Rani", "04/11/1962"],
    ),
    (
        "Driving licence MH12 20180045678 is expiring",
        &["MH12 20180045678"],
    ),
    (
        "my voter card number YKZ4471902 is not found on the website",
        &["YKZ4471902"],
    ),
    ("Emirates ID 784-1985-1234567-1", &["784-1985-1234567-1"]),
    (
        "CPF 111.444.777-35 do cliente João Pereira",
        &["111.444.777-35", "João Pereira"],
    ),
    (
        "NRIC S1234567D belongs to Tan Wei Ling",
        &["S1234567D", "Tan Wei Ling"],
    ),
    (
        "telegram bot 6123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
        &["AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"],
    ),
    (
        "kubectl create secret generic db --from-literal=password=Gr33nTea!",
        &["Gr33nTea!"],
    ),
    ("mysql -u root -pRoot@123 shop < dump.sql", &["Root@123"]),
    (
        "Username: neha.sharma88 / Password: Neha@1998",
        &["neha.sharma88", "Neha@1998"],
    ),
    (
        "ID proof: Aadhaar 4455-6677-8899 of my father Baldev Raj",
        &["4455-6677-8899", "Baldev Raj"],
    ),
];
